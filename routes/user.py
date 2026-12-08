"""用户路由：API Key 管理/设置/会话"""
import asyncio
import json

from quart import Blueprint, request, session, jsonify, Response, render_template, redirect, url_for
from ..app import app
from ..core import *
from .. import social, oauth, upstreams, pricing
from .. import hooks as _hooks
from .. import announcements as _ann
from ..apikey import APIKey, hash_password, verify_password, generate_uid, _get_user_by_name, _verify_user_password
from ..configs import BASEURL, APIKEY, DEBUG_CONSOLE_ENABLED, DEBUG_CONSOLE_SECRET, SSL_ENABLED, SESSION_SECRET, OAUTH_JWT_SECRET, SMTP_CONFIGURED
from .. import configs
from ..constants import CHAR_PRICE_LOOKUP, UNEXCEPT_CHAR, MONEY_PER_MILLION_TOKENS, UNEXCEPT_MODEL, MAX_OVERDRAFT
from ..cloudflare import get_client_ip as _cf_get_client_ip
from .. import waf as _waf
from .. import tokenpolicy as _tokenpolicy
from .. import budget as _budget
from .. import subscription as _subscription
from .. import pay_password as _pay_password
from ..web_urls import login_redirect_url as _login_redirect_url

user_bp = Blueprint('user', __name__)


@user_bp.route('/api/user/budget', methods=['GET'])
async def get_my_budget():
    """当前用户的月度消费预算与本月已消费"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    info = await asyncio.to_thread(_budget.get_budget, session['user'])
    if not info:
        return jsonify({'error': 'User not found'}), 404
    return jsonify(info)


@user_bp.route('/api/user/budget', methods=['POST'])
async def set_my_budget():
    """设置自己的月度消费预算（0 或空 = 取消限制）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    ok, err = await asyncio.to_thread(
        _budget.set_budget, session['user'], data.get('monthly_budget'))
    return (jsonify({'ok': True}) if ok else (jsonify({'error': err}), 400))


@user_bp.route('/api/tokens', methods=['GET'])
async def list_tokens():
    """当前用户的令牌列表（含策略与用量；key 只暴露哈希前缀提示）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    try:
        rows = _tokenpolicy.list_policies(session['user'])
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    return jsonify({'tokens': rows})


@user_bp.route('/api/tokens/<int:key_id>/policy', methods=['POST'])
async def update_token_policy(key_id: int):
    """更新自己令牌的策略（额度/过期/模型白名单/IP白名单/停用）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    ok, err = await asyncio.to_thread(
        _tokenpolicy.set_policy, key_id, session['user'], False,
        label=data.get('label'),
        expires_at=data.get('expires_at'),
        quota=data.get('quota'),
        allowed_models=data.get('allowed_models'),
        ip_whitelist=data.get('ip_whitelist'),
        is_active=data.get('is_active'),
        rpm_limit=data.get('rpm_limit'),
        tpm_limit=data.get('tpm_limit'),
    )
    return (jsonify({'ok': True}) if ok else (jsonify({'error': err}), 400))


@user_bp.route('/api/redeem', methods=['POST'])
async def redeem_code():
    """用户自助兑换充值码到余额"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    from .. import redeem as _redeem
    ok, msg = await asyncio.to_thread(_redeem.redeem, data.get('code'), session['user'])
    return (jsonify({'ok': True, 'message': msg}) if ok
            else (jsonify({'error': msg}), 400))


@user_bp.route('/apikeys', methods=['GET'])
async def list_apikeys():
    """获取当前用户的 API Key 列表"""
    _oerr = await _oauth_ensure_user(['apikeys:read'])
    if _oerr:
        return _oerr
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    username = session['user']
    users = await async_db_query(
        "SELECT apikeys FROM users WHERE user_name = ?",
        (username,)
    )
    
    if not users:
        return jsonify({'error': 'User not found'}), 404
    
    apikeys_str = users[0]['apikeys'] or ''
    apikeys = [k.strip() for k in apikeys_str.split(',') if k.strip()]
    
    return jsonify({'apikeys': apikeys})



@user_bp.route('/apikey', methods=['POST'])
async def create_apikey():
    _oerr = await _oauth_ensure_user(['apikeys:write'])
    if _oerr:
        return _oerr
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    owner = session['user']

    def _gen():
        # 已登录用户直接创建，不需要密码验证
        return APIKey._require_apikey_trusted(owner)

    try:
        new_key = await asyncio.to_thread(_gen)
    except Exception as e:
        return jsonify({'error': str(e)}), 400

    return jsonify({'apikey': new_key}), 201



@user_bp.route('/userinfo', methods=['GET'])
async def userinfo():
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    owner = session['user']

    # 已登录用户直接按用户名查询
    user = await async_db_query(
        "SELECT user_name, balence, apikeys, uid, created_at, is_admin, is_banned, ban_reason, ban_expire_at, max_overdraft, must_change_password, monthly_budget, budget_spent, budget_month FROM users WHERE user_name = ?",
        (owner,)
    )
    if not user:
        session.clear()
        return jsonify({'error': 'User not found'}), 404

    info = user[0]
    
    # 检查是否被封禁
    is_banned, ban_msg = await _is_user_banned(info)
    
    return jsonify({
        'username': info['user_name'],
        'uid': info.get('uid'),
        'balence': info['balence'],
        'max_overdraft': info.get('max_overdraft', 0) or 0,
        'monthly_budget': float(info.get('monthly_budget') or 0.0),
        'budget_spent': round(float(info.get('budget_spent') or 0.0), 6)
                        if (info.get('budget_month') or '') == _budget.current_month() else 0.0,
        'created_at': info.get('created_at'),
        'apikeys': info['apikeys'].split(',') if info['apikeys'] else [],
        'is_admin': bool(info.get('is_admin', 0)),
        'must_change_password': bool(info.get('must_change_password', 0)),
        'is_banned': is_banned,
        'ban_reason': ban_msg if is_banned else ''
    })





@user_bp.route('/api/user/settings', methods=['GET'])
async def get_user_settings():
    """获取用户设置"""
    _oerr = await _oauth_ensure_user(['user:read'])
    if _oerr:
        return _oerr
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    username = session['user']
    user = await async_db_query("SELECT max_sessions FROM users WHERE user_name = ?", (username,))
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    max_sessions = user[0].get('max_sessions', DEFAULT_MAX_SESSIONS)
    if max_sessions is None:
        max_sessions = DEFAULT_MAX_SESSIONS
    max_sessions = int(max_sessions)
    
    return jsonify({
        'max_sessions': max_sessions,
        'max_allowed': MAX_ACTIVE_SESSIONS,
        'min_allowed': 1
    }), 200



@user_bp.route('/api/user/settings', methods=['POST'])
async def update_user_settings():
    """修改用户设置"""
    _oerr = await _oauth_ensure_user(['user:write'])
    if _oerr:
        return _oerr
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    data = await request.get_json() or {}
    max_sessions = data.get('max_sessions')
    
    if max_sessions is None:
        return jsonify({'error': 'max_sessions is required'}), 400
    
    # 验证输入
    try:
        max_sessions = int(max_sessions)
    except (ValueError, TypeError):
        return jsonify({'error': 'max_sessions must be an integer'}), 400
    
    if max_sessions < 1 or max_sessions > MAX_ACTIVE_SESSIONS:
        return jsonify({'error': f'max_sessions must be between 1 and {MAX_ACTIVE_SESSIONS}'}), 400
    
    username = session['user']
    
    # 更新设置
    await async_db_query(
        "UPDATE users SET max_sessions = ? WHERE user_name = ?",
        (max_sessions, username)
    )
    
    logging.info(f"Settings updated: user {username}, max_sessions={max_sessions}")
    return jsonify({
        'message': 'Settings updated successfully',
        'max_sessions': max_sessions
    }), 200



@user_bp.route('/api/user/delete', methods=['POST'])
async def delete_account():
    """注销账号"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    data = await request.get_json() or {}

    username = session['user']
    user = await async_db_query("SELECT * FROM users WHERE user_name = ?", (username,))
    if not user:
        return jsonify({'error': 'User not found'}), 404

    # 不能删除管理员
    if user[0].get('is_admin'):
        return jsonify({'error': 'Admin account cannot be deleted'}), 400

    # 二次验证：独立支付密码 / 动态验证码 / 通行密钥（绝不复用登录密码）
    _su_ok, _su_reason = await _pay_password.web_step_up(username, data)
    if not _su_ok:
        _body, _code = _pay_password.step_up_fail(username, _su_reason)
        return jsonify(_body), _code
    
    uid = user[0].get('uid')
    
    # 删除用户的所有会话
    try:
        sessions = await _get_user_sessions(username)
        for s in sessions:
            await _delete_session(s['session_id'])
    except Exception as e:
        logging.error(f"Delete user sessions failed: {e}")
    
    # 删除用户的充值请求
    await async_db_query("DELETE FROM recharge_requests WHERE user_uid = ?", (uid,))

    # 清除好友关系（防止残留悬空引用，导致给已注销用户发消息时报 Recipient not found）
    await async_db_query("DELETE FROM friends WHERE user_uid = ? OR friend_uid = ?", (uid, uid))

    # 删除用户
    await async_db_query("DELETE FROM users WHERE user_name = ?", (username,))
    
    # 清除 session
    session.clear()
    
    logging.info(f"User account deleted: {username} (UID: {uid})")
    return jsonify({'message': 'Account deleted successfully'}), 200



@user_bp.route('/api/user/sessions', methods=['GET'])
async def get_user_sessions():
    """获取当前用户的活跃会话列表"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    username = session['user']
    
    try:
        sessions = await _get_user_sessions(username)
        current_session_id = session.get('session_id')
        
        # 格式化返回
        result = []
        for s in sessions:
            result.append({
                'session_id': s['session_id'],
                'user_agent': s['user_agent'],
                'ip_address': s['ip_address'],
                'created_at': s['created_at'],
                'last_active_at': s['last_active_at'],
                'is_current': s['session_id'] == current_session_id
            })
        
        return jsonify({
            'sessions': result,
            'max_sessions': MAX_ACTIVE_SESSIONS,
            'current_count': len(result)
        }), 200
    except Exception as e:
        logging.error(f"Get user sessions failed: {e}")
        return jsonify({'error': 'Failed to get sessions'}), 500



@user_bp.route('/api/user/sessions/<session_id>', methods=['DELETE'])
async def delete_user_session(session_id):
    """踢掉某个会话（设备）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    
    username = session['user']
    current_session_id = session.get('session_id')
    
    # 不能踢掉当前会话
    if session_id == current_session_id:
        return jsonify({'error': 'Cannot terminate current session'}), 400
    
    try:
        # 验证会话属于当前用户
        sessions = await _get_user_sessions(username)
        session_ids = [s['session_id'] for s in sessions]
        
        if session_id not in session_ids:
            return jsonify({'error': 'Session not found'}), 404
        
        # 删除会话
        await _delete_session(session_id)
        
        logging.info(f"Session terminated by user: {username}, session_id: {session_id}")
        return jsonify({'message': 'Session terminated successfully'}), 200
    except Exception as e:
        logging.error(f"Delete user session failed: {e}")
        return jsonify({'error': 'Failed to terminate session'}), 500



@user_bp.route('/api/user/2fa', methods=['GET'])
async def get_2fa_state():
    """两步验证状态（对齐 NewAPI 2FA）：是否启用 / 是否待确认 / 剩余恢复码数"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    from .. import twofa as _twofa
    state = await asyncio.to_thread(_twofa.get_state, session['user'])
    return jsonify(state), 200


@user_bp.route('/api/user/2fa/setup', methods=['POST'])
async def setup_2fa():
    """开始绑定：返回 Base32 密钥 + otpauth URI + 二维码 SVG（不启用）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    from .. import twofa as _twofa
    from ..utils.qr import qr_svg
    try:
        from .. import domains as _domains
        issuer = _domains.site_name() or (
            configs.SITE_NAME if getattr(configs, 'SITE_NAME', None) else 'APIProxy')
    except Exception:
        issuer = (configs.SITE_NAME if getattr(configs, 'SITE_NAME', None) else 'APIProxy')
    secret, uri = await asyncio.to_thread(_twofa.begin_setup, session['user'], issuer)
    if not secret:
        return jsonify({'error': uri or 'setup failed'}), 400
    return jsonify({'secret': secret, 'otpauth_uri': uri,
                    'qr_svg': qr_svg(uri) if uri else None,
                    'issuer': issuer, 'digits': _twofa.DIGITS,
                    'period': _twofa.STEP_SECONDS}), 200


@user_bp.route('/api/user/2fa/enable', methods=['POST'])
async def enable_2fa():
    """确认绑定：校验 6 位动态码后启用，并一次性返回恢复码"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    from .. import twofa as _twofa
    codes, err = await asyncio.to_thread(
        _twofa.confirm_enable, session['user'], str(data.get('code') or ''))
    if err:
        return jsonify({'error': err}), 400
    return jsonify({'ok': True, 'recovery_codes': codes}), 200


@user_bp.route('/api/user/2fa/disable', methods=['POST'])
async def disable_2fa():
    """关闭两步验证（需当前动态码或恢复码）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    from .. import twofa as _twofa
    ok, err = await asyncio.to_thread(
        _twofa.disable, session['user'], str(data.get('code') or ''))
    if not ok:
        return jsonify({'error': err}), 400
    return jsonify({'ok': True}), 200


@user_bp.route('/api/user/2fa/recovery', methods=['POST'])
async def regenerate_2fa_recovery():
    """重置恢复码（需当前动态码或旧恢复码）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    from .. import twofa as _twofa
    codes, err = await asyncio.to_thread(
        _twofa.regenerate_recovery, session['user'], str(data.get('code') or ''))
    if err:
        return jsonify({'error': err}), 400
    return jsonify({'ok': True, 'recovery_codes': codes}), 200


# ---------- 通行密钥（WebAuthn / Passkey）----------
@user_bp.route('/api/user/passkeys', methods=['GET'])
async def list_passkeys():
    """已注册的通行密钥列表"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    from .. import webauthn as _wa
    creds = await asyncio.to_thread(_wa.list_credentials, session['user'])
    return jsonify({'credentials': creds, 'rp_id': _wa.rp_id()}), 200


@user_bp.route('/api/user/passkeys/register/options', methods=['POST'])
async def passkey_register_options():
    """注册第一步：下发创建凭据的选项（excludeCredentials 防重复注册同一认证器）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    from .. import webauthn as _wa
    rid = _wa.rp_id()
    creds = await asyncio.to_thread(_wa.list_credentials, session['user'])
    exclude = [{'id': c['credential_id'], 'type': 'public-key',
                'transports': c.get('transports') or []} for c in creds]
    opts = _wa.registration_options(session['user'], None, exclude, rid=rid)
    session['wa_reg'] = _wa.make_challenge_record(
        opts['challenge'], rp_id=rid, origins=_wa.allowed_origins(rid))
    return jsonify({'options': opts}), 200


@user_bp.route('/api/user/passkeys/register', methods=['POST'])
async def passkey_register():
    """注册第二步：校验 attestation 并落库"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    att = data.get('credential') or data.get('attestation') or {}
    resp = att.get('response') or {}
    raw_id = str(att.get('id') or '')
    cdj = resp.get('clientDataJSON')
    att_obj = resp.get('attestationObject')
    if not (raw_id and cdj and att_obj):
        return jsonify({'error': 'Incomplete attestation payload'}), 400

    from .. import webauthn as _wa
    try:
        client_data = json.loads(_wa.b64url_dec(cdj).decode('utf-8'))
    except Exception:
        return jsonify({'error': 'Malformed clientDataJSON'}), 400
    challenge = str(client_data.get('challenge') or '')
    rec = session.get('wa_reg') or {}
    if not _wa.challenge_valid(rec, challenge):
        return jsonify({'error': 'Invalid or expired registration challenge'}), 401

    try:
        cred = _wa.verify_registration(cdj, att_obj, challenge,
                                       rid=rec.get('rp_id') or _wa.rp_id(),
                                       origins=rec.get('origins'))
    except _wa.WebAuthnError as e:
        return jsonify({'error': str(e)}), 400

    transports = att.get('transports') or resp.get('transports') or []
    if not isinstance(transports, list):
        transports = []
    ok = await asyncio.to_thread(
        _wa.add_credential, session['user'], cred,
        [str(t) for t in transports][:8],
        str(data.get('label') or '')[:64],
        rec.get('rp_id') or _wa.rp_id())
    if not ok:
        return jsonify({'error': 'Failed to store credential'}), 500
    session.pop('wa_reg', None)
    return jsonify({'ok': True,
                    'credential_id': _wa.b64url_enc(cred['credential_id'])}), 200


@user_bp.route('/api/user/passkeys/<credential_id>/rename', methods=['POST'])
async def rename_passkey(credential_id):
    """重命名通行密钥（仅备注名，纯本地展示）"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    data = await request.get_json() or {}
    from .. import webauthn as _wa
    ok = await asyncio.to_thread(_wa.rename_credential, session['user'],
                                 credential_id, str(data.get('label') or ''))
    if not ok:
        return jsonify({'error': 'Credential not found'}), 404
    return jsonify({'ok': True}), 200


@user_bp.route('/api/user/passkeys/<credential_id>', methods=['DELETE'])
async def delete_passkey(credential_id):
    """删除通行密钥"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    from .. import webauthn as _wa
    ok = await asyncio.to_thread(_wa.delete_credential, session['user'], credential_id)
    if not ok:
        return jsonify({'error': 'Credential not found'}), 404
    # 最后一把凭据被删除后，登录不再要求通行密钥（TOTP 若启用仍然生效）
    return jsonify({'ok': True}), 200


@user_bp.route("/settings")
async def settings():
    """设置页面"""
    if "user" not in session:
        return redirect(url_for("login_page"))
    return await render_template("settings.html")



@user_bp.route('/apikey/<key>', methods=['DELETE'])
async def delete_apikey(key):
    """删除指定的 API Key"""
    _oerr = await _oauth_ensure_user(['apikeys:write'])
    if _oerr:
        return _oerr
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    owner = session['user']
    
    # 获取用户信息
    users = await async_db_query(
        "SELECT apikeys FROM users WHERE user_name = ?",
        (owner,)
    )
    if not users:
        return jsonify({'error': 'User not found'}), 404
    
    current_keys = users[0]['apikeys'] or ''
    key_list = [k for k in current_keys.split(',') if k]
    
    if key not in key_list:
        return jsonify({'error': 'API key not found'}), 404
    
    # 移除该 key
    key_list.remove(key)
    new_keys = ','.join(key_list)
    
    await async_db_query(
        "UPDATE users SET apikeys = ? WHERE user_name = ?",
        (new_keys, owner)
    )
    
    logging.info(f"API key deleted: user {owner}, key {key[:8]}...")
    return jsonify({'message': 'API key deleted'}), 200







# ---------- 套餐 / 订阅（花账户余额） ----------

@user_bp.route('/api/plans', methods=['GET'])
async def list_plans():
    """列出可订阅套餐（含已解析的权益列表）。"""
    plans = await _subscription.get_plans(only_active=True)
    return jsonify({'plans': plans}), 200


@user_bp.route('/api/subscribe', methods=['POST'])
async def do_subscribe():
    if 'user' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    data = await request.get_json() or {}
    plan_id = (data.get('plan_id') or '').strip()
    if not plan_id:
        return jsonify({'error': 'plan_id required'}), 400
    ok, msg, sub = await _subscription.subscribe(session['user'], plan_id)
    if not ok:
        return jsonify({'error': msg}), 400
    return jsonify({'message': msg, 'subscription': sub}), 200


@user_bp.route('/api/my/subscriptions', methods=['GET'])
async def my_subscriptions():
    if 'user' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    subs = await _subscription.list_my_subscriptions(session['user'])
    # 多个套餐可以并存：active 只是「代表性订阅」，展示与计费以全集/总额度池为准
    active_subs = await _subscription.get_active_subscriptions(session['user'])
    pool = await _subscription.get_quota_pool(session['user'])
    return jsonify({
        'active': active_subs[0] if active_subs else None,
        'subscriptions': subs,
        'active_subscriptions': active_subs,
        'quota_pool': {k: pool[k] for k in ('count', 'granted', 'used', 'left')},
    }), 200


@user_bp.route('/api/my/subscriptions/<int:sub_id>', methods=['DELETE'])
async def cancel_my_subscription(sub_id: int):
    if 'user' not in session:
        return jsonify({'error': 'unauthorized'}), 401
    ok, msg, _ = await _subscription.cancel_subscription(session['user'], sub_id)
    return jsonify({'message': msg}), 200 if ok else 400


@user_bp.route('/plans', methods=['GET'])
async def plans_page():
    if 'user' not in session:
        return redirect(_login_redirect_url(request))
    return await render_template('plans.html')


# ---------- 会话管理（多设备登录限制） ----------




# ---------- 支付密码（独立于登录密码）与敏感操作二次验证 ----------
#
# 历史问题：转账 / 红包 / 注销等高风险操作复用登录密码确认，登录密码泄露或
# 会话被劫持即等于资金口令泄露；OIDC 自动建号拿到的是随机密码，用户无从得知。
# 现在统一走 pay_password.step_up：支付密码 / 动态验证码 / 通行密钥，任一即可，
# 登录密码不再被接受作为资金因子。


def _pay_signals(st: dict) -> dict:
    return {
        'has_pay_password': bool(st.get('has_pay_password')),
        'can_totp': bool(st.get('totp_enabled')),
        'can_passkey': int(st.get('passkey_count') or 0) > 0,
    }


@user_bp.route('/api/user/pay-password', methods=['GET'])
async def pay_password_state():
    """支付密码状态：是否已设置、可用因子、设置时间。"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    owner = session['user']
    await asyncio.to_thread(_pay_password.ensure_once)
    st = await asyncio.to_thread(_pay_password.state, owner)
    if not st.get('exists'):
        return jsonify({'error': 'User not found'}), 404
    return jsonify({'state': st, 'signals': _pay_signals(st)}), 200


@user_bp.route('/api/user/pay-password', methods=['POST'])
async def pay_password_set():
    """设置 / 修改支付密码。

    首次设置：有登录密码的账号需再验证登录密码 / TOTP / Passkey 之一；
    修改：需当前支付密码 / TOTP / Passkey 之一。
    新支付密码不得与登录密码相同。
    """
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    allowed, _ = _check_rate_limit('pay_password')
    if not allowed:
        return jsonify({'error': 'Too many requests, please try again later'}), 429

    owner = session['user']
    await asyncio.to_thread(_pay_password.ensure_once)
    data = await request.get_json() or {}
    new_pw = str(data.get('new_password') or data.get('pay_password') or '')
    old_pay = str(data.get('old_password') or '')
    login_pw = str(data.get('login_password') or '')
    code = str(data.get('totp_code') or data.get('code') or '')
    assertion = data.get('passkey') if isinstance(data.get('passkey'), dict) else None

    passkey_ok = False
    if assertion:
        passkey_ok = await _pay_password.verify_stepup_assertion(assertion, owner)

    ok, err = await asyncio.to_thread(
        _pay_password.set_pay_password, owner, new_pw,
        old_pay=old_pay, login_password=login_pw, totp_code=code, passkey_ok=passkey_ok)
    st = await asyncio.to_thread(_pay_password.state, owner)
    if not ok:
        return jsonify({'error': err, 'state': st, 'signals': _pay_signals(st)}), 400
    return jsonify({'ok': True, 'state': st, 'signals': _pay_signals(st)}), 200


@user_bp.route('/api/user/stepup/passkey/options', methods=['POST'])
async def stepup_passkey_options():
    """为敏感操作下发通行密钥挑战（purpose=stepup，绑定当前账号，一次性）。"""
    if 'user' not in session:
        return jsonify({'error': 'Not logged in'}), 401
    allowed, _ = _check_rate_limit('stepup')
    if not allowed:
        return jsonify({'error': 'Too many requests, please try again later'}), 429

    owner = session['user']
    from .. import webauthn as _wa
    creds = await asyncio.to_thread(_wa.list_credentials, owner)
    if not creds:
        return jsonify({'error': 'no_passkey'}), 404
    allow = [{'id': c['credential_id'], 'type': 'public-key',
              'transports': c.get('transports') or []} for c in creds]
    rid = _wa.rp_id()
    opts = _wa.authentication_options(allow, rid=rid)
    session[_pay_password.STEPUP_SESSION_KEY] = _wa.make_challenge_record(
        opts['challenge'], purpose='stepup', user=owner, rp_id=rid,
        origins=_wa.allowed_origins(rid))
    return jsonify({'options': opts}), 200
