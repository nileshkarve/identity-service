# Engineering Coding Standards

This document defines the mandatory coding, architectural, database, logging, configuration, and testing standards for Spring Boot backend services. All pull requests must comply with these guidelines before merge.

## 1. Architecture, Dependencies & Package Structure

* **Spring-First Dependencies:** Prefer official Spring Framework and Spring Boot starter libraries over third-party dependencies to minimize transitive vulnerabilities and simplify upgrades.
* **Simple, Predictable Package Layout:** Keep package hierarchies flat and intuitive:

```text
com.company.project
├── api / controller
├── service
│   └── impl
├── repository / persistence
├── model / dto
├── entity
├── config
├── util
└── constant
```

* **Constructor Injection Only:** Use constructor injection across all Spring beans, including test and BDD step-definition classes. Never use field-level `@Autowired`.
* **Program to Interfaces:** Declare interfaces for services and external integration clients, and inject the interface rather than the concrete implementation. Do not create interfaces for passive data structures (DTOs, entities, constants, or stateless utilities).

### Good vs. Bad

```java
// BAD: Field injection and concrete implementation coupling
@RestController
public class OrderController {
    @Autowired
    private OrderServiceImpl orderService;
}

// GOOD: Constructor injection via Lombok and interface coupling
@RestController
@RequiredArgsConstructor
public class OrderController {
    private final OrderService orderService;
}
```

## 2. Code Quality, Simplicity & Modern Java Conventions

* **Modern Syntax & Zero Deprecations:** Align with the latest features of the active Java and Spring Boot versions (`record`s for DTOs, pattern matching, `RestClient`). Never use deprecated classes, methods, or properties.
* **YAGNI & Minimalist Design:** Build only what current requirements demand. Avoid speculative abstractions, unnecessary object creation, redundant mapping layers, and over-splitting cohesive logic across excessive classes.
* **Method & Constructor Complexity Caps:**
  * Maximum **7 arguments** per method or constructor. Group related parameters into a `record` if needed.
  * Maximum **15 lines** of executable logic per method. Extract cohesive `private` helper methods within the same class before creating new classes.
* **Constants & Enums:** Extract repeated string literals, regexes, and formatters into Enums or a `final` Constants class with a private constructor. Keep single-class literals as `private static final` constants.
* **Explicit, Clean Imports:** Remove all unused imports from source and test files before committing. Never use wildcard (`.*`) package imports—every import must explicitly reference the exact class.
* **Idiomatic Emptiness Checks:** Use dedicated emptiness methods such as `List.isEmpty()`, `Map.isEmpty()`, and `String.isEmpty()` instead of comparing `size() == 0` or `length() == 0`.
* **Lombok for Boilerplate:** Use `@Getter`, `@Setter`, `@RequiredArgsConstructor`, `@Builder`, `@ToString`, and `@Slf4j` where appropriate. On JPA `@Entity` classes, never use `@Data`, and always exclude lazy relationships from `@ToString` and `@EqualsAndHashCode`.
* **Zero Sonar Debt:** Resolve all Sonar Bugs, Vulnerabilities, Security Hotspots, and Code Smells prior to merge.

### Good vs. Bad

```java
// BAD: Wildcard import, unused import, @Data on a JPA entity, too many parameters, magic strings, and size() == 0
import java.util.*; // Wildcard import!
import java.math.BigDecimal; // Unused import!

@Data
@Entity
public class OrderEntity {
    @Id private Long id;
    @OneToMany(fetch = FetchType.LAZY) private List<OrderItemEntity> items;
}

public void createOrder(String userId, String sku, int qty, String currency,
                        String coupon, String channel, String region, boolean express,
                        List<String> tags) {
    if (tags.size() == 0 || "EXPRESS".equals(channel)) { /* ... */ }
}

// GOOD: Explicit class imports, safe Lombok on Entity, record for parameters, Enum for literals, and isEmpty()
import java.util.List;

@Getter
@Setter
@ToString(onlyExplicitlyIncluded = true)
@Entity
public class OrderEntity {
    @Id
    @ToString.Include
    private Long id;

    @OneToMany(fetch = FetchType.LAZY)
    private List<OrderItemEntity> items;
}

public record CreateOrderCommand(
    String userId, String sku, int qty, String currency, OrderChannel channel, List<String> tags
) {}

public void createOrder(CreateOrderCommand command) {
    if (command.tags().isEmpty() || OrderChannel.EXPRESS == command.channel()) { /* ... */ }
}
```

## 3. Database, JPA & Liquibase Standards

* **Liquibase Indented YAML Only:** Author all Liquibase changelogs strictly in block-indented YAML syntax—never inline flow maps (`{ ... }`).
* **Database-Agnostic Column Datatypes:** Declare column datatypes for every supported database engine in central Liquibase property definitions and reference them via `${...}` placeholders instead of hardcoding raw types like `VARCHAR(50)`.
* **Identifier Length & Naming Portability:** Keep all table, column, index, and constraint names to **30 characters or fewer** for cross-database and legacy Oracle compatibility. Use `UPPER_SNAKE_CASE`.
* **Index-Aligned Queries & Minimal Round Trips:** Align `JOIN` and `WHERE` clauses with table indexes (respecting composite index leftmost-prefix order). Prevent N+1 queries using `JOIN FETCH`, `@EntityGraph`, or batch fetching.

### Good vs. Bad (Liquibase YAML)

```yaml
# BAD: Inline flow maps, hardcoded datatypes, identifier > 30 chars
databaseChangeLog:
  - changeSet: { id: 1, author: dev, changes: [ { createTable: { tableName: CUSTOMER_SUBSCRIPTION_BILLING_HISTORY, columns: [ { column: { name: EMAIL, type: VARCHAR(100) } } ] } } ] }

# GOOD: Block-indented YAML, centralized datatype properties, <= 30 char names
databaseChangeLog:
  - property:
      name: type.varchar.100
      value: VARCHAR2(100 CHAR)
      dbms: oracle
  - property:
      name: type.varchar.100
      value: VARCHAR(100)
      dbms: postgresql,h2

  - changeSet:
      id: 001-create-cust-billing-hist
      author: dev
      changes:
        - createTable:
            tableName: CUST_BILLING_HIST
            columns:
              - column:
                  name: CUSTOMER_EMAIL
                  type: ${type.varchar.100}
                  constraints:
                    nullable: false
```

### Good vs. Bad (JPA Queries)

```java
// BAD: Triggers N+1 queries when iterating over order.getItems()
List<OrderEntity> orders = orderRepository.findByCustomerId(customerId);

// GOOD: Single round trip aligned with index on CUSTOMER_ID
@Query("SELECT o FROM OrderEntity o JOIN FETCH o.items WHERE o.customerId = :customerId")
List<OrderEntity> findWithItemsByCustomerId(@Param("customerId") String customerId);
```

## 4. Date, Time & Centralized Utilities

* **UTC `Instant` Everywhere:** Capture, process, and persist all point-in-time timestamps strictly as `java.time.Instant` (never `java.util.Date`, `Calendar`, or `LocalDateTime`).
* **Centralized Utility Classes:** Consolidate all recurring, stateless helper logic into dedicated `final` utility classes (with `private` constructors) rather than duplicating logic across services. Examples include:
  * `DateTimeHandler`: Default application-wide formatters and overloaded conversion methods accepting `Instant`, `ZoneId`, and custom input/output patterns.
  * `StringUtils` / `MaskingUtils`: Common sanitization, normalization, and PII masking helpers.
  * `JsonUtils` / `CollectionUtils`: Standardized serialization/deserialization and null-safe collection helpers.

### Good vs. Bad

```java
// BAD: Using legacy Date and duplicating formatting/masking logic inline
Date now = new Date();
String formatted = new SimpleDateFormat("yyyy-MM-dd").format(now);
String maskedEmail = email.replaceAll("(^[^@]{2}|(?!^)\\G)[^@]", "$1*");

// GOOD: Using Instant and centralized stateless utilities
public final class DateTimeHandler {
    private static final DateTimeFormatter DEFAULT_FORMATTER =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    private DateTimeHandler() {}

    public static String formatDefault(Instant instant) {
        return DEFAULT_FORMATTER.format(instant);
    }

    public static String format(Instant instant, String pattern, ZoneId zoneId) {
        return DateTimeFormatter.ofPattern(pattern).withZone(zoneId).format(instant);
    }
}

public final class MaskingUtils {
    private MaskingUtils() {}

    public static String maskEmail(String email) {
        if (email == null || !email.contains("@")) return "***";
        int atIndex = email.indexOf('@');
        return email.substring(0, Math.min(2, atIndex)) + "***" + email.substring(atIndex);
    }
}

// Usage
String formatted = DateTimeHandler.formatDefault(Instant.now());
String maskedEmail = MaskingUtils.maskEmail(user.email());
```

## 5. Logging & Observability

* **No Console Printing:** Never use `System.out`, `System.err`, or `e.printStackTrace()`.
* **Lombok `@Slf4j`:** Add loggers exclusively via `@Slf4j`.
* **Mandatory Traceability Logging:**
  * Log method entry and exit at `INFO` level with key business identifiers (IDs, codes, statuses).
  * Log all values compared in `if` conditions at `DEBUG` level.
  * Log processed variables and results at `INFO` or `DEBUG` level based on severity.
  * Always use parameterized SLF4J placeholders (`{}`) rather than string concatenation.
  * **Never** log secrets, tokens, passwords, or unmasked PII.
* **Correlation IDs (MDC):** Propagate a request correlation ID (`X-Correlation-Id`) into SLF4J MDC for every incoming request.

### Good vs. Bad

```java
// BAD: System.out, string concatenation, missing context, logging secrets
public BigDecimal applyDiscount(Order order, String apiKey) {
    System.out.println("Applying discount with key " + apiKey);
    if (order.getTotal().compareTo(THRESHOLD) > 0) {
        return order.getTotal().multiply(DISCOUNT_RATE);
    }
    return order.getTotal();
}

// GOOD: @Slf4j, entry/exit INFO, condition DEBUG, parameterized placeholders
@Slf4j
@Service
public class PricingServiceImpl implements PricingService {

    @Override
    public BigDecimal applyDiscount(Order order) {
        log.info("START applyDiscount: orderId={}, total={}", order.getId(), order.getTotal());

        BigDecimal total = order.getTotal();
        log.debug("Evaluating discount eligibility: orderId={}, total={}, threshold={}",
            order.getId(), total, THRESHOLD);

        BigDecimal finalAmount = total.compareTo(THRESHOLD) > 0
            ? total.multiply(DISCOUNT_RATE)
            : total;

        log.debug("Computed finalAmount={} for orderId={}", finalAmount, order.getId());
        log.info("END applyDiscount: orderId={}, finalAmount={}", order.getId(), finalAmount);
        return finalAmount;
    }
}
```

## 6. Configuration & Environment Management

* **Strict Property Separation:** Keep properties common across all environments in `application.yml`. Move environment-specific values strictly to profile files (`application-dev.yml`, `application-uat.yml`, `application-prod.yml`). Retain a commented placeholder in `application.yml` noting that the property is picked from the environment-specific file.
* **Centralized Environment Variable Bindings:** Declare all properties populated from OS/container environment variables (`${VAR_NAME}`) strictly in `application.yml`.
* **Zero Hardcoded Secrets:** Never commit passwords, API keys, or tokens into any YAML or test file.

### Good vs. Bad

```yaml
# BAD: Hardcoded prod values and env vars scattered in profile files
# application-prod.yml
spring:
  datasource:
    url: ${DB_URL}
    password: MyHardcodedPassword123!

# GOOD: application.yml (common properties + all env var bindings + commented overrides)
spring:
  application:
    name: order-service
  datasource:
    url: ${DB_URL}
    username: ${DB_USERNAME}
    password: ${DB_PASSWORD}

app:
  # Picked from environment-specific properties file (application-{env}.yml)
  # feature-flag-new-checkout: false
  default-page-size: 20

# GOOD: application-prod.yml (strictly environment-specific non-secret overrides)
app:
  feature-flag-new-checkout: true
```

## 7. API Design, Security & Error Handling

* **Swagger-First Executability:** Every workflow (including authentication and multi-step flows) must be executable directly from Swagger UI / OpenAPI without requiring a frontend UI.
* **DTO–Entity Isolation:** Never accept or return JPA `@Entity` objects in controllers. Always use immutable `record` DTOs.
* **Boundary Validation:** Validate incoming payloads at the controller boundary using Jakarta Validation (`@Valid`, `@NotBlank`, `@Positive`).
* **Mandatory Pagination:** Never return unbounded lists from collection `GET` endpoints; enforce `Pageable` with a capped maximum page size.
* **Centralized Exception Handling:** Handle all exceptions in a single `@RestControllerAdvice` returning RFC 9457 `ProblemDetail` payloads. Never swallow exceptions in empty `catch` blocks.

### Good vs. Bad

```java
// BAD: Exposes JPA entity, no validation, unbounded list
@GetMapping("/orders")
public List<OrderEntity> getAllOrders() {
    return orderRepository.findAll();
}

// GOOD: OpenAPI documented, validated DTO, paginated response
@Operation(summary = "Create a new order", description = "Creates an order and returns its summary.")
@PostMapping("/orders")
public ResponseEntity<OrderResponse> createOrder(@Valid @RequestBody CreateOrderRequest request) {
    return ResponseEntity.status(HttpStatus.CREATED).body(orderService.create(request));
}

@Operation(summary = "List orders", description = "Returns a paginated list of orders.")
@GetMapping("/orders")
public Page<OrderResponse> listOrders(@PageableDefault(size = 20) Pageable pageable) {
    return orderService.listOrders(pageable);
}
```

## 8. Transactions, Concurrency & Performance

* **Non-Negotiable Performance:** Treat latency, throughput, and memory footprint as first-class constraints.
* **Service-Layer Transaction Boundaries:** Place `@Transactional` only on public service methods (never on controllers or repositories). Use `@Transactional(readOnly = true)` for read queries to skip Hibernate dirty checking.
* **Stateless Beans:** Keep all Spring singleton beans strictly stateless—never store request-scoped data in instance fields.
* **Optimistic Locking:** Add `@Version` to mutable entities exposed to concurrent updates.
* **Outbound Timeouts:** Configure explicit connect and read timeouts on every outbound HTTP client (`RestClient` / `WebClient`).

### Good vs. Bad

```java
// BAD: Stateful field in singleton bean, missing readOnly = true
@Service
public class OrderServiceImpl implements OrderService {
    private String currentUserId; // Thread-safety bug!

    @Transactional
    public OrderResponse getOrder(Long id) { /* ... */ }
}

// GOOD: Stateless bean, readOnly transaction for queries
@Service
@RequiredArgsConstructor
public class OrderServiceImpl implements OrderService {
    private final OrderRepository orderRepository;

    @Override
    @Transactional(readOnly = true)
    public OrderResponse getOrder(Long id) { /* ... */ }
}
```

## 9. Testing & BDD Standards

### Core Rules
* **BDD-Only Strategy:** Do not write standalone JUnit unit tests. Validate behavior via end-to-end BDD scenarios (JUnit Platform is permitted solely as the Cucumber `@Suite` runner).
* **WireMock Over Mockito:** Never use Mockito in BDD tests. Stub and verify external HTTP integrations exclusively with **WireMock**.
* **Constructor Injection in Tests:** Use constructor injection in step-definition and test helper classes rather than `@Autowired` fields.

### Step Organization, Utilities & State Management
* **Common Steps Class:** Extract all duplicate step definitions and shared verification methods (e.g., HTTP status assertions, auth header setup, common error payload checks) into a dedicated `CommonSteps` class to keep the test codebase DRY and readable.
* **Dedicated REST & Context Utilities:** Encapsulate HTTP execution, header/token attachment, and response storage in reusable test utility classes (e.g., `RestClientHelper` and a scenario-scoped `ScenarioContext`) rather than duplicating HTTP client boilerplate inside every step class.
* **Reset WireMock Between Scenarios:** Always call `wireMockServer.resetAll()` in a `@Before` or `@After` hook so stubs from one scenario never leak into another.

### Database Isolation & Spring Context Lifecycle
* **Independent Database Seeding & Cleanup:** Seed only the data required for each scenario (or feature) and explicitly clear the in-memory database (e.g., H2) after each scenario/feature via `@After` hooks. This guarantees test isolation and prevents unbounded in-memory growth that causes `OutOfMemoryError` / heap space issues.
* **Serial Loading of Multiple Spring Contexts:** Minimize the number of distinct Spring test contexts (`@CucumberContextConfiguration`). When multiple Spring contexts are unavoidable (e.g., testing different profile configurations), execute those test suites **serially** rather than in parallel to prevent JVM heap exhaustion, port collisions, and context-thrashing.

### Industry-Standard Gherkin & Execution Practices
* **Declarative Over Imperative Gherkin:** Write feature files in business language describing *what* the system should do—not *how* (avoid raw URLs, JSON payloads, or database table names in `.feature` files).
* **Scenario Outlines for Data-Driven Tests:** Use `Scenario Outline` with `Examples` tables for boundary/validation variations instead of copy-pasting near-identical scenarios.
* **No `Thread.sleep()`:** For asynchronous workflows (events, scheduled jobs, queues), use **Awaitility** with bounded timeouts instead of fixed `Thread.sleep()` calls.
* **Consistent Tagging:** Tag scenarios clearly (e.g., `@smoke`, `@regression`, `@orders`) to support selective CI execution.

### Good vs. Bad (Gherkin Feature File)

```gherkin
# BAD: Imperative, exposes raw URLs and JSON, duplicated scenarios
Scenario: Create order fails when quantity is 0
  When I send a POST request to "/api/v1/orders" with body '{"sku":"ABC","qty":0}'
  Then the HTTP status code is 400

# GOOD: Declarative business language, Scenario Outline for variations
@orders @regression
Scenario Outline: Order creation rejects invalid quantities
  Given an active product with SKU "ABC-100" exists
  When the customer places an order for "ABC-100" with quantity <qty>
  Then the response status should be 400
  And the error code should be "INVALID_QUANTITY"

  Examples:
    | qty |
    | 0   |
    | -5  |
```

### Good vs. Bad (Step Definitions, Utilities & Hooks)

```java
// BAD: Mockito, field injection, duplicated HTTP calls, no DB cleanup
public class OrderStepDefs {
    @Autowired
    private PaymentClient paymentClient;

    @When("the customer places an order")
    public void placeOrder() {
        Mockito.when(paymentClient.charge(any())).thenReturn(approved());
        // Raw RestTemplate / WebClient boilerplate repeated in every step class...
    }
}

// GOOD: Constructor injection, WireMock, shared RestTestHelper & ScenarioContext, DB cleanup
@RequiredArgsConstructor
public class CommonSteps {
    private final ScenarioContext scenarioContext;

    @Then("the response status should be {int}")
    public void verifyStatus(int expectedStatus) {
        assertThat(scenarioContext.getLastResponse().getStatusCode().value())
            .isEqualTo(expectedStatus);
    }
}

@RequiredArgsConstructor
public class OrderSteps {
    private final WireMockServer wireMockServer;
    private final RestTestHelper restTestHelper;
    private final ScenarioContext scenarioContext;

    @When("the customer places an order for {string} with quantity {int}")
    public void placeOrder(String sku, int qty) {
        wireMockServer.stubFor(post(urlEqualTo("/api/v1/charges"))
            .willReturn(okJson("{\"status\":\"APPROVED\"}")));

        ResponseEntity<String> response = restTestHelper.post(
            "/api/v1/orders", new CreateOrderRequest(sku, qty));
        scenarioContext.setLastResponse(response);
    }
}

@RequiredArgsConstructor
public class DatabaseAndMockHooks {
    private final DatabaseCleanupHelper dbCleanupHelper;
    private final WireMockServer wireMockServer;
    private final ScenarioContext scenarioContext;

    @After
    public void tearDown() {
        dbCleanupHelper.truncateAllTables(); // Prevents heap buildup & state leakage
        wireMockServer.resetAll();
        scenarioContext.clear();
    }
}
```

## 10. Key Guardrails & CI Quality Gates

| Tension / Gate | Practical Rule |
| :--- | :--- |
| **Mandatory Logging vs. Performance & Security** | Keep `INFO` entry/exit logs on controller, service, and integration boundaries; use `DEBUG`/`TRACE` inside tight loops or low-level helpers. Never log secrets or raw PII. |
| **15-Line / 7-Arg Cap vs. Minimalist Design** | Extract cohesive `private` methods within the same class rather than spawning tiny single-method classes. Use `record`s as parameter objects. |
| **Lombok `@ToString` vs. JPA Performance** | Annotate JPA entities with `@ToString(onlyExplicitlyIncluded = true)` and mark only scalar IDs/codes with `@ToString.Include`. |
| **Multiple Spring Contexts in BDD** | Keep distinct `@CucumberContextConfiguration` contexts to a minimum and run multi-context suites serially to avoid heap/port contention. |
| **Automated CI Enforcement** | Enforce formatting (Spotless/Checkstyle), Sonar Quality Gates, BDD coverage thresholds, and dependency vulnerability scanning (OWASP/Dependabot) in CI. |