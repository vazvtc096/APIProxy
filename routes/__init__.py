"""路由蓝图注册聚合。

所有路由模块在此统一注册到 Quart app 实例上。

**自 2026-12 起改由 `module_registry` 驱动**：哪个蓝图注册、什么时候注册，
取决于该模块是否启用（`ENABLED_MODULES` / `modules.enabled` / DB 运行时开关）。
未启用的模块**连 import 都不会发生**——这是「选择性加载」的全部意义：
省启动时间、省内存、少一个可被探测的攻击面。

模块划分、依赖关系、门禁与热重载见 `module_registry.py` 的模块级文档。
"""
from .. import module_registry as _modules


def register_blueprints(app):
    """按模块启用状态注册蓝图。返回 {模块名: 失败原因}。

    单个模块 import / 注册失败**不影响其它模块**（记录后跳过），
    启动可继续——这是与「一崩全崩」的旧实现最重要的差别。
    """
    errors = _modules.register_blueprints(app)
    if errors:
        for name, reason in errors.items():
            # 由 module_registry 记过日志，这里只汇总一行便于定位
            pass
        summary = '; '.join(f'{k}: {v}' for k, v in errors.items())
        import logging
        logging.getLogger(__name__).error(f'部分模块加载失败：{summary}')
    return errors
