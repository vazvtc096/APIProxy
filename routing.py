"""路由层：模型映射 + 上游健康状态 + 负载均衡/故障转移。

- 模型映射（DB 表 model_mappings）：请求模型【A】→ 上游【B】的【C】模型。
  B 为空 = 任意可用上游；B 多个 = 候选集合（数量相当于正则中的 *，按优先级+健康度挑选）。
  pattern 支持精确名与 '前缀*' 通配（'*' 结尾），先精确后通配，按 id 稳定排序。
- 健康状态（内存）：运行时错误计数 + 冷却窗口（连续失败进入冷却，冷却期内
  负载均衡把该上游排到最后/跳过），由定时探测与真实请求共同更新。
- 负载均衡：优先级（priority 越小越优先）为第一序，健康度为第一优先约束——
  「代价（失败概率）> 优先级收益」时路由到下一个候选，并在链上做逐个故障转移。
- 定时探测（可关闭）：每 interval 秒对每个启用上游发一次 max_tokens≤100 的
  最低成本请求，失败即记入健康状态，避免用户请求时才撞上坏上游。
"""
import asyncio
import logging
import time

from . import db

# ---------- 健康状态（进程内） ----------
# name -> {'consecutive': n, 'cooldown_until': ts, 'last_ok': ts, 'last_fail': ts,
#          'total': n, 'fail': n, 'latency_ema': ms, 'cooldown_epochs': n}
_HEALTH: dict = {}
_FAIL_THRESHOLD = 2        # 连续失败 N 次进入冷却
_COOLDOWN_SECONDS = 60     # 基础冷却窗口（第一轮退避时长）
_COOLDOWN_MAX = 3600       # 退避封顶（configs.ROUTING.cooldown_max_seconds 可调，默认 1h）
_PROBE_LATENCY_EMA_ALPHA = 0.3


def _cooldown_max() -> int:
    """冷却退避上限（configs.ROUTING.cooldown_max_seconds，最低 60s）。"""
    try:
        from . import configs
        return max(60, int((getattr(configs, 'ROUTING', {}) or {}).get('cooldown_max_seconds', _COOLDOWN_MAX)))
    except Exception:
        return _COOLDOWN_MAX


def _state(name: str) -> dict:
    if name not in _HEALTH:
        _HEALTH[name] = {'consecutive': 0, 'cooldown_until': 0.0,
                         'last_ok': 0.0, 'last_fail': 0.0,
                         'total': 0, 'fail': 0, 'latency_ema': 0.0,
                         'cooldown_epochs': 0}
    return _HEALTH[name]


def record_success(name: str, latency_ms: float):
    st = _state(name)
    recovered = st['cooldown_until'] > time.time()   # 曾处于冷却 = 刚恢复
    st['consecutive'] = 0
    st['cooldown_until'] = 0.0
    st['cooldown_epochs'] = 0   # 恢复即完全复位（NewAPI 自动恢复语义）
    st['last_ok'] = time.time()
    st['total'] += 1
    st['latency_ema'] = (latency_ms if not st['latency_ema']
                         else _PROBE_LATENCY_EMA_ALPHA * latency_ms
                         + (1 - _PROBE_LATENCY_EMA_ALPHA) * st['latency_ema'])
    if recovered:
        try:
            from . import notify
            notify.notify('上游恢复', f"上游 {name} 已恢复正常")
        except Exception:
            pass


def record_failure(name: str):
    st = _state(name)
    now = time.time()
    was_healthy = now >= st['cooldown_until']
    st['consecutive'] += 1
    st['last_fail'] = now
    st['total'] += 1
    st['fail'] += 1
    if st['consecutive'] >= _FAIL_THRESHOLD:
        # 冷却指数退避（自动禁用等价）：每进入一个「新冷却周期」轮次 +1，
        # 时长 60 * 2^(epochs-1) 封顶 cooldown_max_seconds（默认 1h）。
        # 冷却期内继续失败只顺延当前轮次时长，不翻倍；一次成功全部复位。
        if was_healthy:
            st['cooldown_epochs'] = st.get('cooldown_epochs', 0) + 1
        epochs = max(1, st.get('cooldown_epochs', 1))
        secs = min(_COOLDOWN_SECONDS * (2 ** (epochs - 1)), _cooldown_max())
        st['cooldown_until'] = now + secs
        logging.warning(f"upstream '{name}' unhealthy: {st['consecutive']} consecutive failures, "
                        f"cooldown {secs}s (epoch {epochs})")
        if was_healthy:   # 仅在健康→故障的翻转点推送，冷却期内重复失败不刷屏
            try:
                from . import notify
                notify.notify('上游故障',
                              f"上游 {name} 连续 {st['consecutive']} 次失败，"
                              f"已摘除负载均衡 {secs} 秒")
            except Exception:
                pass


def is_healthy(name: str) -> bool:
    st = _HEALTH.get(name)
    if not st:
        return True
    return time.time() >= st['cooldown_until']


def health_snapshot() -> dict:
    """供管理端查看的健康状态只读快照"""
    now = time.time()
    out = {}
    for name, st in _HEALTH.items():
        out[name] = {**st, 'healthy': now >= st['cooldown_until'],
                     'cooldown_remaining': max(0.0, st['cooldown_until'] - now)}
    return out


# ---------- 渠道亲和性（会话粘滞，对齐 NewAPI 渠道亲和） ----------
# (owner, model) -> (upstream_name, expire_ts)
# 同一用户在同一模型上的连续请求短时粘住同一渠道：提高上游 KV cache 命中率，
# 也让多轮对话的 tool_call / 前缀缓存行为更稳定。TTL 由 configs.ROUTING
# .affinity_ttl_seconds 控制（默认 300s，0 = 关闭）；渠道失败即清除，自动换路。
_AFFINITY: dict = {}
_AFFINITY_TTL_DEFAULT = 300.0
_AFFINITY_MAX_ENTRIES = 4096


def _affinity_ttl() -> float:
    try:
        from . import configs
        return max(0.0, float((getattr(configs, 'ROUTING', {}) or {})
                              .get('affinity_ttl_seconds', _AFFINITY_TTL_DEFAULT)))
    except Exception:
        return _AFFINITY_TTL_DEFAULT


def note_affinity(key, upstream_name: str):
    """记录/续期一次成功调用的亲和（worker 每次成功后调用）。"""
    if not key or not upstream_name:
        return
    ttl = _affinity_ttl()
    if ttl <= 0:
        return
    _AFFINITY[key] = (upstream_name, time.time() + ttl)
    # 简单防膨胀：超上限时顺手清理过期项
    if len(_AFFINITY) > _AFFINITY_MAX_ENTRIES:
        now = time.time()
        for k in [k for k, (_n, exp) in _AFFINITY.items() if exp < now]:
            _AFFINITY.pop(k, None)


def clear_affinity(key, upstream_name: str = None):
    """清除亲和（该渠道失败时调用；upstream_name 给定则仅当指向它时清除）。"""
    if not key:
        return
    cur = _AFFINITY.get(key)
    if cur and (upstream_name is None or cur[0] == upstream_name):
        _AFFINITY.pop(key, None)


def affinity_snapshot() -> dict:
    """供管理端查看的亲和状态只读快照（{"owner@model": upstream}）。"""
    now = time.time()
    return {f"{k[0]}@{k[1]}": v[0] for k, v in _AFFINITY.items() if v[1] > now}


# ---------- 模型映射 ----------
_MAP_CACHE = {'rows': None, 'ts': 0.0}
_MAP_TTL = 30.0


def _load_mappings() -> list:
    """从 DB 读映射表（30s 缓存）。表不存在返回 []。"""
    now = time.time()
    if _MAP_CACHE['rows'] is not None and now - _MAP_CACHE['ts'] < _MAP_TTL:
        return _MAP_CACHE['rows']
    rows = []
    try:
        conn = db.get_conn()
        try:
            cur = conn.cursor()
            cur.execute("SELECT id, pattern, upstreams, target_model, enabled "
                        "FROM model_mappings WHERE enabled = 1 ORDER BY id")
            for r in cur.fetchall():
                d = dict(r) if not isinstance(r, dict) else r
                ups = [u.strip() for u in (d.get('upstreams') or '').split(',') if u.strip()]
                rows.append({'pattern': d['pattern'], 'upstreams': ups,
                             'target': d['target_model']})
        finally:
            conn.close()
    except Exception as e:
        logging.error(f"load model_mappings failed: {e}")
        rows = []
    _MAP_CACHE['rows'] = rows
    _MAP_CACHE['ts'] = now
    return rows


def invalidate_mapping_cache():
    _MAP_CACHE['rows'] = None
    _MAP_CACHE['ts'] = 0.0


def map_model(model: str):
    """返回 (目标模型, 允许的上游名列表或 None=任意)。无匹配映射时原样返回。"""
    for m in _load_mappings():
        p = m['pattern']
        if p.endswith('*'):
            if model.startswith(p[:-1]):
                return m['target'], (m['upstreams'] or None)
        elif p == model:
            return m['target'], (m['upstreams'] or None)
    return model, None


def build_chain(model: str, requested_name: str = None, affinity_key=None) -> list:
    """构造按尝试顺序排列的候选链 [(client, upstream_name, 实际请求模型), ...]。

    顺序 = 健康优先 + 优先级次之；映射限定的上游集合之外的候选被剔除。
    全部不健康时仍返回优先级顺序的完整链（尽力而为，冷却只是降权不是拉黑）。

    affinity_key（(owner, model) 元组，可选）：渠道亲和性命中且该渠道
    健康时，把它提到链首（同渠道连续命中上游 KV cache；失效自动回落）。
    """
    from . import upstreams
    target, allowed = map_model(model)
    cands = upstreams.iter_candidates(target, requested_name)
    if allowed:
        cands = [c for c in cands if c[1] in allowed]
    # 健康优先分区（按名判断，避免对含客户端对象的 tuple 做 O(n^2) 等值比较）
    ordered, sick = [], []
    for c in cands:
        (ordered if is_healthy(c[1]) else sick).append(c)
    ordered += sick
    # 渠道亲和性：命中且健康 -> 提到链首
    if affinity_key:
        cur = _AFFINITY.get(affinity_key)
        if cur and time.time() < cur[1] and is_healthy(cur[0]):
            for i, c in enumerate(ordered):
                if c[1] == cur[0]:
                    if i:
                        ordered.insert(0, ordered.pop(i))
                    break
    return [(client, name, target) for client, name, _prio in ordered]


# ---------- 定时健康探测（可关闭） ----------
_PROBER_THREAD = None


async def _probe_once() -> int:
    """对所有启用上游各发一次最低成本探测，返回探测的上游数。

    模型选择：配置 probe_model 指定；否则取该上游模型目录里的第一个
    （配合 max_tokens=1 + 短 prompt，成本最小化）。目录未知时跳过。
    """
    from . import upstreams, configs
    hc = getattr(configs, 'UPSTREAM_HEALTH', {}) or {}
    fixed_model = hc.get('probe_model')
    max_tokens = int(hc.get('max_tokens', 1))
    n = 0
    for u in list(configs.UPSTREAMS):
        if not u.get('enabled'):
            continue
        name = u['name']
        client = upstreams.get_client(name)
        if client is None:
            continue
        model = fixed_model
        if not model:
            cat = upstreams.upstream_models(name)
            model = sorted(cat)[0] if cat else None
        if not model:
            continue  # 目录未知：不盲猜（打错模型名会白白污染健康状态）
        t0 = time.perf_counter()
        try:
            await asyncio.wait_for(
                client.chat.completions.create(
                    model=model,
                    messages=[{'role': 'user', 'content': 'ping'}],
                    max_tokens=max_tokens,
                    timeout=30,
                ), timeout=45)
            record_success(name, (time.perf_counter() - t0) * 1000)
        except Exception as e:
            record_failure(name)
            logging.warning(f"health probe {name} ({model}) failed: {e}")
        n += 1
    return n


async def _prober_loop():
    from . import configs
    while True:
        hc = getattr(configs, 'UPSTREAM_HEALTH', {}) or {}
        if not hc.get('enabled'):
            await asyncio.sleep(30)  # 关闭状态下低频空转，热开启无需重启
            continue
        interval = max(30, int(hc.get('interval_seconds', 300)))
        try:
            await _probe_once()
        except Exception as e:
            logging.error(f"health probe round failed: {e}")
        await asyncio.sleep(interval)


def start_health_prober():
    """启动定时探测后台线程（独立事件循环，幂等；可在无 asyncio loop 的启动期调用）"""
    import threading
    global _PROBER_THREAD
    if _PROBER_THREAD is not None and _PROBER_THREAD.is_alive():
        return

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(_prober_loop())
        except Exception as e:
            logging.error(f"health prober loop exited: {e}")

    _PROBER_THREAD = threading.Thread(target=_run, daemon=True, name='upstream-health-prober')
    _PROBER_THREAD.start()
    logging.info("upstream health prober started")
