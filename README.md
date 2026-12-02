# 快速开始



## 项目概览

WebSec Clickjacking Lab 是一个本地 Web 安全课程项目。项目使用虚构账户和模拟业务，观察浏览器的页面嵌入策略、会话 Cookie 和业务确认机制如何影响点击劫持防护。

| 模块 | 用途 |
| --- | --- |
| 模拟业务与合作方页面 | 用交易记录和余额核对业务结果，并以合法嵌入作为对照 |
| 防御实验台 | 查看 CSP `frame-ancestors` 和 `X-Frame-Options` 等策略的响应头，比较配置前后的浏览器行为 |
| 审计控制台 | 对照响应头的静态分析与浏览器的动态观察 |
| HTTPS 与 SameSite 专项 | 比较不同站点关系和 Cookie 设置下的会话行为 |

第一次使用时，可以从下方第 0 步开始。需要了解各服务的职责时，可查阅[架构说明](docs/architecture.md)。

## 如何阅读实验结果

[最终报告](docs/final-report.md)记录了覆盖 **28 种配置、3 种浏览器、954 个用例**的主实验，其中含正常对照。主实验的 954 个用例均通过流程和证据验收。阅读报告时，可以结合页面嵌入结果和交易记录等业务证据，判断防护是否达到了预期效果。

静态与动态审计在两侧均给出结论的 873 个嵌入检查中一致，这项数据衡量的是可嵌入性判断的一致程度。另有 96 个 [SameSite 专项](docs/https-samesite.md)用例，使用独立的统计口径。

## 0. 你需要什么

- **Python 3.12 或更高**（`python --version` 确认；Windows 安装时勾选 "Add python.exe to PATH"）
- 能联网一次（装依赖用，之后离线可跑）
- 端口 **5100–5400** 空闲

## 1. 解压后，先自检

```bash
cd websec-lab
python start.py doctor
```

它会检查 Python 版本、依赖、配置文件和端口。有红字按提示处理即可。

## 2. 一键装依赖（只需一次）

```bash
python start.py setup
```

网络慢可以手动用镜像：

```bash
python -m pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```

> 动态审计（auditor 真浏览器验证）还需要浏览器。**装了 Chrome 或 Edge 的机器可以跳过**；没有的话执行一次：
> `python -m playwright install chromium`

## 3. 启动

更新代码后，先停止之前运行的四个服务，再启动。`demo` 会先自动执行数据库迁移，保留已有账号和业务记录。

```bash
python start.py demo
```

Windows 会为每个服务开一个窗口；macOS / Linux 在当前终端后台运行。脚本会等健康检查通过后打印入口。

只想跑某一个服务：

```bash
python start.py db upgrade
python start.py run victim
python start.py run attacker
```

## 4. 打开四个入口

| 地址 | 用途 |
|---|---|
| http://127.0.0.1:5100/ | 受害者账户服务（测试账号 `alice` / `alice-lab`） |
| http://127.0.0.1:5200/demo/classic | 分屏演示（攻击 + 受害者台账同屏） |
| http://127.0.0.1:5300/wallet | 合作方钱包页（合法嵌入对照） |
| http://127.0.0.1:5400/defense | 防御实验台：选择方案、应用到目标服务、查看真实响应头与前后验证 |
| http://127.0.0.1:5400/audit | 审计控制台（填 URL 一键出报告） |
| http://127.0.0.1:5400/audit/experiments | 隔离批量实验、热力矩阵与防御业务对照 |
| http://127.0.0.1:5400/audit/boundaries | 规范边界与真实 HTTPS/SameSite 实验 |

审计控制台中选择防御配置、浏览器和视口后点击「运行审计」。任务完成后，可分别打开各浏览器的报告，下载 HTML、JSON、Markdown；选择两份历史报告可查看「配置前后对照」并下载摘要。勾选诱导点击验证时，系统会在本地测试账户执行模拟业务操作，并在报告中列出本次关联的交易或授权。

单次审计支持 S1–S7、动态光标和双窗口共九种场景，以及专项分析和过程回放。批量与规范实验使用独立数据库和随机端口。防御课堂演示见[防御实验台演示](docs/防御实验台演示.md)，审计与 HTTPS 准备见[审计平台运行与演示](docs/审计平台运行与演示.md)。

## 5. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `python` 找不到 | 用 `py -3.12`（Windows）或 `python3`（macOS/Linux）代替 |
| 端口被占用 | 关掉占用进程，或改 `config/lab.yaml` 里的 `port` |
| 演示页"点了没反应" | victim 防御档被留在拦截档：场景页顶部有黄条和「切回无防御」按钮 |
| 审计报"找不到浏览器" | 执行 `python -m playwright install chromium`，或安装 Chrome |
| 依赖装不上 | 换国内镜像（见第 2 步） |

## 6. 不想用命令行装依赖？

项目根目录也保留了 `pyproject.toml`，可以用 pip 安装成命令：

```bash
python -m pip install -e .
websec-lab doctor
```

装完 `websec-lab` 命令即可全局使用；`start.py` 与它等价，二者任选其一。
