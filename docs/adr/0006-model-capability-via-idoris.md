# ADR-0006 · 模型能力由 iDoris 提供，Bridge 与 Relay 不托管、不路由模型

- **状态：** 已接受 2026-12-08
- **日期：** 2026-12-08

## 背景

产品需要「托管模型」这一能力：没有自己电脑或不想在本机跑模型的用户，也要能通过 LINE 用上 AI（见 [ADR-0007](0007-shared-idoris-oa.md) 的 S、O 形态）。现有文档的边界是 Bridge 不做模型路由、Relay 不托管模型（[01 §5](../01-VISION-PRODUCT.md)、[03 §2](../03-SYSTEM-ARCHITECTURE.md)、[ADR-0001](0001-local-first-agent-boundary.md)）。需要说清托管模型由谁提供，以免在 Bridge 里再写一套模型路由。

iDoris 是独立的 Rust 模型管理项目（[iDoris README](https://github.com/iDoris-ai/iDoris/blob/main/README.md)），已有的能力和状态如下：

- 模型路由、virtual key（推理和模型发现都需要）、预算与准入账本。
- v0.5.0 起，同一套代码用环境变量 `IDORIS_FORM` 切换三种形态：云（idoris.ai/api 对外）、组织（后端自己部署）、个人（本机）。不设 `IDORIS_FORM` 时云相关路由不挂载。本机和组织形态在本机服务不了时，可以经显式同意回落到云端档（`idoris cloud pair`）。来源：[iDoris v0.5.0 发布说明](https://github.com/iDoris-ai/iDoris/blob/main/docs/releases/v0.5.0.md)。
- v0.6.0 起，iDoris 是 Agent24 的必选核心（IDORIS-CORE），由它探测、拉起并监管本地 oMLX。来源：[v0.6.0 发布说明](https://github.com/iDoris-ai/iDoris/blob/main/docs/releases/v0.6.0.md)。v0.6.1、v0.7.0（2026-12-07，加了本地 on_demand 流式）没有改变上述形态。
- **云形态目前没有可用的上游。** 许可表 17 条端点全部是 `dpa: unsigned`，`allowed_data_classes` 为空；iDoris README 与 v0.5.0、v0.6.0 发布说明都写明不能对外承诺 idoris.ai/api 可用。泰国 PDPA 的相关结论也还要泰国律师复核。

## 决定

1. **Bridge（Relay 与 Connector）不托管模型、不路由模型、不选择模型。** 这一条与 ADR-0001 相同，没有变化。Relay 不持有任何模型 API key 或 iDoris virtual key。
2. **AI 能力层（L4）就是 iDoris。** 调用链是：SNS → Relay → Connector → Agent（默认 Agent24）→ iDoris → 本地模型或托管上游。Bridge 只投递消息；Agent 调用 iDoris；用本地模型还是托管模型，由 iDoris 按其形态、路由策略和租户同意决定。
3. **「托管模型」指 iDoris 的云形态或由我们运营的组织形态**，不在本仓库另建推理服务或模型代理。
4. **模型用量的计量、预算和限额归 iDoris 的账本。** Relay 的计量只管消息和投递，与 [07 §4](../07-COST-OPEN-SOURCE.md) 的「不把模型 Token 与消息费混在一起」一致。
5. [03 §3](../03-SYSTEM-ARCHITECTURE.md) 的规则不变：Connector 离线时，Relay 不得改用云端模型替客户回复。

## 后果

- 本仓库不需要模型相关代码。托管与本地的区别只在 Agent 和 iDoris 一侧。
- **阻塞依赖：** S、O 两种形态的生产使用依赖 iDoris 云形态有可用上游（签好 DPA、放开相应数据类别）。这件事在 iDoris 仓库里尚未完成，不能写成已具备。在此之前，S、O 只能用于实验，实验用哪种模型要在实验方案里单独写明。
- **实验期可走的路径（2026-12-08 核对 iDoris v0.7.0）：** iDoris 只发布 Apple Silicon macOS 版，没有 Linux 版。目前可行的做法是：一台放在泰国的 Mac 跑 personal 形态，绑定到 tailnet 地址；调用方的 virtual key 只放开 `local_only`，用本地模型。备选是手写一张付费 `http_service` 卡，指向云端 API，但要先解决 PDPA 告知同意和供应商条款。iDoris 的订阅中转（claude/codex CLI）按其设计只供本人本地自用，不得用来服务 LINE 用户。
- 把群聊文本送到托管模型，同时涉及 LINE User Data Policy 的第三方披露条款和泰国 PDPA（[LINE User Data Policy](https://terms2.line.me/LINE_Developers_user_data_policy)、[PDPC](https://www.pdpc.or.th/)）。这一项要和 iDoris 的 PDPA 律师复核一起解决。
- [03 §4](../03-SYSTEM-ARCHITECTURE.md) 中「Agent24 当前生产 ModelRouter 仍以 oMLX/Ollama 为主，iDoris Provider 属于后续工作」是 2026-10-21 的核验结果，iDoris v0.6.0 之后需要按 Agent24 当前代码重新核对。

## 未决问题

- **Agent 主机放在哪里。** 没有电脑的用户（S 形态的全部用户，以及部分 O 形态客户）需要有人在某处运行 Connector + Agent24，并连接 iDoris。谁来运营、数据控制者是谁、租户之间如何隔离、渠道凭据放在哪里，都属于「Agent 主机部署」问题，不属于 Relay，本 ADR 不做设计，另开 ADR 决定。无论 Agent 主机放在哪里，Relay 的职责和协议都不因此改变。

## 否决的方案

1. 在 Relay 或 Connector 里加模型路由或模型代理：与 iDoris 重复，并把模型凭据放进低信任的公网组件。
2. 直接接第三方模型 API（绕开 iDoris）：失去预算、准入、隐私策略和审计，与 [docs/08](../08-ROADMAP-ACCEPTANCE.md) 的「不新增第二套模型路由」冲突。

参见 [ADR-0001](0001-local-first-agent-boundary.md)、[ADR-0007](0007-shared-idoris-oa.md)、[架构](../03-SYSTEM-ARCHITECTURE.md)。
