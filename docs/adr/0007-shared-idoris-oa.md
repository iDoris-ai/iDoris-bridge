# ADR-0007 · 接受共享的 iDoris 官方账号（S 形态），与客户自有 OA 并列

- **状态：** 已接受 2026-12-08；S 形态的生产使用以下文「实验门槛」的结果为前提
- **日期：** 2026-12-08

## 背景

现有文档把「客户拥有自己的 OA」作为默认，并在 [ADR-0001](0001-local-first-agent-boundary.md) 中否决了「所有客户共用一个 iDoris Bot」，理由是商户身份和归属不对。这个理由对面向顾客的商户成立。

但学生、上班族、摊贩这类普通用户不会去注册 OA、开 Messaging API、配 webhook。他们只能通过 iDoris 自己的 OA（加好友或拉进群）来使用。现有的实习生原型实际上就是这种形态。2026-12-08 的产品策略分析建议先用一个共享 OA 做两周痛点验证。

## 决定

接受共享的 iDoris OA，与客户自有 OA 并列，共三种形态：

| 形态 | 谁的 OA | 模型 | 适合 | 状态 |
|---|---|---|---|---|
| **S** 共享 | iDoris 官方账号 | iDoris 托管（[ADR-0006](0006-model-capability-via-idoris.md)） | 个人、团队工作群、自用的小店主和中介 | 本 ADR 新增；先做实验 |
| **O** 自有 OA + 托管 | 客户自己的 | iDoris 托管 | 面向顾客的小店 | 新增；依赖 iDoris 云形态 |
| **L** 自有 OA + 本地 | 客户自己的 | 客户本地 Agent24 + 本地 iDoris | 重隐私的公司、开发者 | 现有主线（[P1-L1](../08-ROADMAP-ACCEPTANCE.md)） |

- 面向顾客的商户客服仍走 O 或 L。ADR-0001 否决「共用 Bot」的理由（商户身份与归属）对这类用途继续有效。
- [ADR-0002](0002-account-ownership-and-credentials.md) 的账号归属与凭据规则继续适用于 O 和 L。S 形态的 OA、channel secret 和 access token 属于 iDoris，存放位置取决于 ADR-0006 中尚未决定的 Agent 主机问题。

## 实验门槛

S 形态先用于一次两周的验证实验，生产使用等实验结果出来再定。

- 痛点 A：泰语、中文、英文混用的工作群。功能是逐条翻译和每日三语摘要。
- 找 8 个这样的群，免费使用 10 天，第 10 天发付款链接，价格 ฿390/群/月。
- 通过线：8 个群里至少 2 个真的付款，口头答应不算。
- 未通过时，S 不进入生产，本 ADR 重新评审。
- 实验期间同样要遵守下文的 LINE 数据规则（入群隐私说明、群信息 24 小时、unsend 删除）。

## 后果

**LINE 平台约束：**

- **一个群同时只能有一个 OA。** 群里用了 iDoris 的 OA，就不能同时放客户自己的 OA；从 S 转到 O，要先把 iDoris 的 OA 移出群。来源：[LINE 群聊文档](https://developers.line.biz/en/docs/messaging-api/group-chats/)。
- **user ID 按 provider 发放。** 同一个人在 iDoris provider 下和在客户自己 provider 下的 user ID 不同，channel 也不能在 provider 之间迁移。所以从 S 转到 O 时，不能把用户身份对应关系带过去。不同服务取得的 LINE 用户信息也不得互相关联（User Data Policy 3.2.5）。来源：[获取 user ID](https://developers.line.biz/en/docs/messaging-api/getting-user-ids/)、[Provider 设计说明](https://developers.line.biz/en/tips/2026/06/25/provider-design-basics/)。
- **数据保留（LINE User Data Policy 3.2.3）：** 好友信息和群信息最多保存 24 小时，告知用户也不能延长；其他 LINE 用户信息保存超过 24 小时须告知用户。收到 unsend 事件后，要让该消息在我们的数据库和管理界面里不可再查看、不可再使用。来源：[LINE User Data Policy](https://terms2.line.me/LINE_Developers_user_data_policy)、[接收消息文档](https://developers.line.biz/en/docs/messaging-api/receiving-messages/)。在 S 形态下，iDoris 是 OA 运营方，这些义务和泰国 PDPA 的义务都由 iDoris 承担，不再是客户。

**费用：**

- **泰国 Reply API 自 2027-02-01 起收费。** 每个 OA 每月前 25,000 条免费，不结转；超出后要买「Unlimited」，฿5,000/月，须经 LINE 指定代理商购买，账号迁到代理商平台。来源：[LINE Thailand 公告 2026-10-30](https://lineforbusiness.com/th/news/20261030)。
- 客户自有 OA（O、L）每天约 833 条才用完，小店基本碰不到。共享 OA 由所有 S 用户共同消耗：按每个活跃用户每天 5 条回复估算，约 167 个日活就用完；按每个逐条翻译群每天 100 条估算，不到 10 个群就用完。这两个每天条数是假设，要用实验数据替换。
- 因此 S 形态必须有**按租户的配额**和**费用告警**。
- Push 按收件人数计费，计入 OA 套餐额度（[LINE 计费](https://developers.line.biz/en/docs/messaging-api/pricing/)）。[ADR-0003](0003-delivery-and-cost-semantics.md) 的「付费 Push 默认关闭」继续适用。
- **未确认：** 群内的一次 Reply 是按请求、按消息对象，还是按群成员人数计入 25,000 条，公告没有写。OA Manager 里的自动回复是否计入，公告也没有写。这两点决定痛点 A 的成本，要在 2027-02 之前向 LINE 代理商书面确认。

## 未决问题

- S 用户没有电脑，Connector + Agent 由谁、在哪里运行：见 ADR-0006「未决问题」，不在 Relay 内解决。
- 把群聊全文送到托管模型，是否符合 LINE 第三方披露条款和泰国 PDPA：需要书面法律意见。
- 25,000 条的计数口径（见上）。

## 否决的方案

1. 只保留客户自有 OA：普通用户无法自己开 OA，产品触达不到 S 形态的目标人群。
2. 不做实验直接把 S 推到生产：付费意愿、群内留存和回复条数都没有证据，且 2027-02 后共享 OA 的回复成本没有上限保护。

参见 [ADR-0001](0001-local-first-agent-boundary.md)、[ADR-0002](0002-account-ownership-and-credentials.md)、[ADR-0006](0006-model-capability-via-idoris.md)、[费用](../07-COST-OPEN-SOURCE.md)。
