# 审计模块文档

> 审计是本项目区别于"复现漏洞"的核心能力：
> 不依赖人工判断，自动回答三个问题——
> **配置对不对、浏览器怎么执行、业务有没有真的被改**。

## 一、模块组成

```text
auditor/
├── fetch.py            抓取目标（重定向链 + 本地白名单防护）
├── headers.py          响应头归一化（多值保序、CSP/XFO 逗号拆分）
├── origins.py          来源解析与 CSP 来源表达式匹配
├── parsers.py          XFO / CSP frame-ancestors / Set-Cookie 解析器
├── rules.py            规则库 WS001–WS012 + 风险评分
├── analyzer.py         静态分析编排（来源权限矩阵、冲突识别）
├── hijack_points.py    候选敏感控件扫描（basis 依据 + 截图标注）
├── report.py           合并报告（静态+动态+一致性，三格式）
├── compare.py          配置前后对照
├── task_queue.py       后台任务队列（SQLite 状态 + 阶段上报）
├── audit_console.py    /audit 网页控制台
├── routes.py           /api/rules、/api/analyze
└── dynamic/            真实浏览器动态审计
    ├── session.py      Chrome/Edge/Firefox 生命周期 + 视口
    ├── collectors.py   证据采集（控制台/网络/CSP/截图/失败现场）
    ├── runner.py       审计编排（登录→嵌入→点击→业务核对）
    ├── models.py       统一结果结构
    └── probe_routes.py 探针 harness 页面
```

## 二、两种审计方式

### 1. 静态分析（不打开浏览器）

只看 HTTP 响应头和 Cookie 属性：

- 解析 XFO（DENY / SAMEORIGIN / 废弃的 ALLOW-FROM / 非法值 / 重复头）
- 解析 CSP frame-ancestors（多策略交集、Report-Only、畸形指令）
- 解析 Set-Cookie（SameSite / Secure / HttpOnly）
- 判定语义对齐 RFC 7034 和 CSP3（SAMEORIGIN 全链同源；
  frame-ancestors 逐祖先逐策略）
- 输出：12 条规则（WS001–WS012）+ 来源权限矩阵 + 风险评分

### 2. 动态审计（真实浏览器）

Playwright 驱动本机 Chrome / Edge / Firefox：

```text
登录目标账户（Cookie 持久化）
  → 探针页嵌入目标（多信号判定能否嵌入）
  → 坐标点击诱导按钮
  → 查询业务状态前后对比
  → 全部证据落盘（截图/控制台/网络/失败现场）
```

**多信号嵌入判定**（关键技术点）：
Chromium 下被阻断和成功跨域加载的 iframe 页内信号相同
（contentDocument 都是 null），页内 JS 无法独立判定。
方案：组合驱动侧控制台消息（XFO / CSP 各有特征文案，
排除 Report-Only 同文陷阱）+ iframe 加载计数 + 超时兜底。

## 三、三类结果（一次审计同时回答）

| 结果类别 | 内容 | 判定依据 |
|---|---|---|
| 嵌入结果 | 目标能否被第三方页面装入 iframe | 响应头 + 浏览器实际行为 |
| 会话状态 | 嵌入时是否带着受害者登录态 | 登录结果 / 嵌入文档是否为登录页 |
| 业务结果 | 点击后敏感操作是否真的执行 | victim 数据库前后记录级对比 |

总体结论五选一：

- vulnerable　已验证敏感操作被触发
- protected　本次来源的嵌入被浏览器阻断
- partial　　可嵌入但点击未触发（业务层拦截）
- embeddable 可嵌入，业务影响未验证
- inconclusive 证据不足

## 四、三轮开发成果

| 轮次 | 解决的问题 | 关键交付 |
|---|---|---|
| 第一轮 | 条件和结论对不上 | 来源对齐（requested/actual）、统一配置、
三类结果分离、记录级业务归因、防御前后快照、串行锁 |
| 第二轮 | 过程黑盒、证据不完整 | 任务队列（进度条+防重复+重启恢复）、
三格式下载、关键文档独立保留、Cookie 值脱敏 |
| 第三轮 | 结果无法比较复核 | 多浏览器依次运行、双通道信号四态、
配置前后对照（compare 模块） |

## 五、验证状态

- 审计相关测试 147 项（静态 110 基线 + 三轮新增 37）
- 全量 390 项测试通过（连续多轮零失败）
- 真实浏览器 e2e 覆盖三轮全部验收用例
- 静态判定与动态行为一致率 100%（跨 Chrome/Edge/Firefox）

## 六、使用入口

```text
网页控制台  http://127.0.0.1:5400/audit
规则库      http://127.0.0.1:5400/api/rules
命令行      websec-lab analyze / audit / audit-report
配置对照    POST /audit/compare（前后两份报告并排）
```
