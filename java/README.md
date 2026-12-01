# 真人视讯百家乐 B2B 商户 SDK — Java 17

零第三方依赖（仅用 JDK 17 标准库 `java.net.http.HttpClient`、`javax.crypto.Mac`、`BigInteger` 与内置 RFC-8259 `JsonCodec`）。本 SDK 未发布至 Maven Central，支持直接拷贝 `src/main/java` 源码引入或通过 `mvn install` 安装至本地仓库。

## 安装、编译与单测

```bash
git clone --branch v1.7.0 --depth 1 https://github.com/bebebus/baccarat-openapi-sdk.git
cd baccarat-openapi-sdk/java
bash run-tests.sh          # 零 Maven 依赖直接编译并运行全部单测
# 或安装至本地 ~/.m2：mvn install
```

> **测试提示**：由于本模块保持零第三方依赖（`pom.xml` 未引入 JUnit / Surefire 测试框架），`mvn test` 与 `mvn install` 会跳过独立的 `SdkTestRunner`；请务必运行 `bash run-tests.sh` 执行全部单元测试与跨语言黄金向量校验。

## 快速开始（S2S 客户端）

> **连接池复用提示**：每个 `Client` 实例内部持有一个独立的 `java.net.http.HttpClient` 连接池与工作线程池；生产环境请将单个 `Client` 实例作为单例/Bean 在请求间长期复用，切勿每次请求 `new Client(...)`。

```java
import cloud.cniia.baccarat.sdk.BaccaratSdk.*;
import java.util.List;
import java.util.Map;

Config cfg = new Config(
    System.getenv("B2B_API_KEY"),
    System.getenv("B2B_SECRET"), // 切勿 Base64 解码
    Environment.SANDBOX,         // 生产环境用 Environment.PRODUCTION 并显式传 baseUrl
    null,
    8000,
    true                         // 可选：附加 X-Timestamp 防重放请求头（±300s）
);
Client client = new Client(cfg);

Map<String, Object> tablesRes = client.listTables(Map.of("currency", "USD"));
@SuppressWarnings("unchecked")
List<Map<String, Object>> tables = (List<Map<String, Object>>) ((Map<String, Object>) tablesRes.get("data")).get("tables");
if (tables == null || tables.isEmpty()) throw new IllegalStateException("No open USD tables");

Map<String, Object> res = client.createGameUrl(Map.of(
    "username", "player_9527",
    "tableId", tables.get(0).get("tableId"),
    "platform", "H5",
    "language", "zh-CN",
    "currency", tables.get(0).get("currency"),
    "lobbyUrl", "https://merchant.example.com/lobby",
    "ipAddress", "203.0.113.42"
));
System.out.println(res.get("data"));

// v1.6.0 新增：主站余额变动推送（player/balance-notify）、实时在线人数查询（game/ccu）与分页钱包状态反查
Map<String, Object> notifyRes = client.notifyPlayerBalance(Map.of(
    "username", "player_9527", "currency", "USD", "reason", "DEPOSIT"
));
Map<String, Object> ccuRes = client.getGameCcu(); // 或 client.getGameCcu(Map.of("tableId", "T-A2"))
Map<String, Object> wtsRes = client.getWalletTransactionStatus(Map.of(
    "username", "player_9527", "fromTime", 1764190000000L, "toTime", 1764210000000L,
    "pageNo", 1, "pageSize", 200
)); // data 返回 transactions[], pageNo, pageSize, total, hasMore
System.out.println(notifyRes.get("data"));
System.out.println(ccuRes.get("data"));
System.out.println(wtsRes.get("data"));
```

## 钱包回调接入示例（纯回调服务无需 `baseUrl`）

> 生产环境请基于数据库唯一索引实现 `WalletHandler`（包括 `onAdjustment`）；`InMemoryWallet` 仅用于本地联调与单测。在 Spring Boot / Servlet 中务必读取未解析的原始请求字节 `byte[] rawBody`。

```java
import cloud.cniia.baccarat.sdk.BaccaratSdk;
import cloud.cniia.baccarat.sdk.BaccaratSdk.*;
import cloud.cniia.baccarat.sdk.JsonCodec;
import java.util.Map;
import java.util.Objects;

WalletHandler dbWallet = new WalletHandler() {
    @Override public Map<String, Object> onBalance(Map<String, Object> req) {
        // 只读余额查询
        return BaccaratSdk.walletOk(Objects.toString(req.get("traceId"), ""), Objects.toString(req.get("username"), ""), Objects.toString(req.get("currency"), ""), "1000.00");
    }
    @Override public Map<String, Object> onBet(Map<String, Object> req) {
        // 按 transactionId 幂等扣款
        return BaccaratSdk.walletOk(Objects.toString(req.get("traceId"), ""), Objects.toString(req.get("username"), ""), Objects.toString(req.get("currency"), ""), "900.00");
    }
    @Override public Map<String, Object> onBetResult(Map<String, Object> req) {
        // 已扣款注单忽略会话过期放行派彩
        return BaccaratSdk.walletOk(Objects.toString(req.get("traceId"), ""), Objects.toString(req.get("username"), ""), Objects.toString(req.get("currency"), ""), "1100.00");
    }
    @Override public Map<String, Object> onRollback(Map<String, Object> req) {
        // 未扣成返回 BaccaratSdk.walletError(traceId, StatusCode.SC_TRANSACTION_NOT_EXISTS, "never deducted")
        return BaccaratSdk.walletOk(Objects.toString(req.get("traceId"), ""), Objects.toString(req.get("username"), ""), Objects.toString(req.get("currency"), ""), "1000.00");
    }
    @Override public Map<String, Object> onAdjustment(Map<String, Object> req) {
        // CREDIT / DEBIT 调账
        return BaccaratSdk.walletOk(Objects.toString(req.get("traceId"), ""), Objects.toString(req.get("username"), ""), Objects.toString(req.get("currency"), ""), "1020.00");
    }
};

WebhookDispatcher dispatcher = new WebhookDispatcher(
    System.getenv("B2B_API_KEY"),
    System.getenv("B2B_SECRET"),
    dbWallet
);
// Map<String, Object> resp = dispatcher.handle(request.getRequestURI(), request.getHeader("X-API-Key"), request.getHeader("X-Signature"), rawBodyBytes);
// String jsonOut = JsonCodec.stringify(resp);
```

### 生产回调 4 项强制不变量

1. **同玩家正常路径串行 + 跨玩家 4 路并发**：`v1.6.0` 起同一玩家单局多注的 `/wallet/bet_result` 按 `(createdAt ASC, id ASC)` 在正常路径下按 `(operatorId, userId)` 串行推送，跨玩家保持单商户最多 4 路并发；若某票触发瞬态重试，同局后续注单仍会继续推进不阻塞开奖。数据库层仍须对玩家钱包行使用 `SELECT ... FOR UPDATE` 或原子 `UPDATE ... SET balance = balance + delta` + `UNIQUE(transaction_id)`。
2. **确定性末票 `isEndRound` 与出站 `X-Timestamp`**：`v1.6.0` 起同一玩家同局仅最后一张非 `REJECTED` 注单携带 `isEndRound: 1`，其余较早注单为 `isEndRound: 0`（首推与重试均确定性一致）；仍须按 `betId` / `transactionId` 逐票入账。平台出站 `/wallet/*` 回调默认附带 13 位毫秒 `X-Timestamp` 请求头，但**不参与 `X-Signature` 计算**（验签仍仅覆盖原始请求体字节）。
3. **终态拦截与 `~5.07h` 重试窗口**：返回 `HTTP 200` 非 JSON 或无瞬态 `SC_*` 的非 2xx JSON 会使 `/wallet/bet_result` 立即挂起 `HELD` 且 0 次重试；瞬态错误按 **1 次首次 + 12 次自动重试（约 `5.07h`）** 退避重试（`WebhookDispatcher` 已自动将未捕获 `Exception`（含 Kotlin / Groovy / Lombok `@SneakyThrows` 抛出的 `SQLException`、`IOException` 等受检异常）映射为 `SC_OPERATOR_TIMEOUT`）。
4. **0 位小数币种（如 `JPY`）零值为 `"0"`**：切勿用 `"0.00".equals(...)` 判零，请使用 `BaccaratSdk.decimalToLedgerUnits(...)` 比较。
5. **多币种 `/wallet/balance` 与共享 `b2bt_` Token（`v1.7.0`）**：可使用 `BaccaratSdk.walletOk(traceId, username, currency, balance, ts, List<WalletBalanceItem>)` 输出可选 `data.balances[]`（最多 64 项，传 `null` 或空列表自动省略）；`InMemoryWallet.addCurrency(...)` 支持同 `b2bt_` token 多币种联调。
