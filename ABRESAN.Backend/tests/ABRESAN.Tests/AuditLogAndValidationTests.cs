using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using ABRESAN.Application.Common.Interfaces;
using ABRESAN.Application.Common.Options;
using ABRESAN.Application.DTOs;
using ABRESAN.Domain.Common;
using ABRESAN.Domain.Enums;
using ABRESAN.Infrastructure.Persistence;
using ABRESAN.Infrastructure.Security;
using ABRESAN.Tests.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace ABRESAN.Tests;

public sealed class AuditLogAndValidationTests : IAsyncLifetime
{
    private readonly AbresanTestFactory _factory = new();

    public Task InitializeAsync() => _factory.InitializeAsync();
    public Task DisposeAsync() => _factory.DisposeAsync();

    [Fact]
    public async Task AuditLogs_ShouldRecordSecurityEvents_RedactSecrets_AndRejectAllMutationHttpMethods()
    {
        var anonClient = _factory.CreateClient();
        var gmLogin = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.auditor", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gmLogin.AccessToken);

        // Trigger a failed login attempt
        await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.auditor", "BadSecret#999!", null, null));

        // Save a secret system setting
        var setResp = await gmClient.PutAsJsonAsync("/api/v1/system/settings",
            new UpsertSystemSettingRequest("sms.gateway.api_key", "TOP_SECRET_VALUE_999", "string", "Integrations", "کلید درگاه پیامک", true, "تست مخفی‌سازی کلید"));
        setResp.EnsureSuccessStatusCode();
        var savedSetting = (await setResp.Content.ReadFromJsonAsync<SystemSettingDto>())!;
        Assert.Equal("********", savedSetting.Value);

        // Query audit logs
        var auditResp = await gmClient.GetAsync("/api/v1/audit-logs?page=1&pageSize=50");
        auditResp.EnsureSuccessStatusCode();
        var rawJson = await auditResp.Content.ReadAsStringAsync();

        Assert.Contains("LOGIN_FAILED_INVALID_PASSWORD", rawJson);
        Assert.Contains("SYSTEM_SETTING_UPSERTED", rawJson);
        Assert.DoesNotContain("TOP_SECRET_VALUE_999", rawJson);
        Assert.DoesNotContain("StrongPass#2026!", rawJson);
        Assert.DoesNotContain("BadSecret#999!", rawJson);

        // Audit logs must NOT expose POST, PUT, or DELETE endpoints (405 Method Not Allowed)
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await gmClient.DeleteAsync("/api/v1/audit-logs")).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await gmClient.PostAsJsonAsync("/api/v1/audit-logs", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await gmClient.PutAsJsonAsync("/api/v1/audit-logs", new { })).StatusCode);
    }

    [Fact]
    public async Task IdempotencyMiddleware_ShouldReplayIdenticalPost_RejectPayloadMismatch_AndNeverCacheAuthTokens()
    {
        var anonClient = _factory.CreateClient();
        var gmLogin = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.idemp", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gmLogin.AccessToken);

        const string idempKey = "dept-create-key-001";
        var payload = new CreateDepartmentRequest("IDEMP-1", "واحد تست Idempotency", null, null);

        // 1. First request creates department -> 201 Created
        using var req1 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/organization/departments");
        req1.Headers.Add("Idempotency-Key", idempKey);
        req1.Content = JsonContent.Create(payload);
        var resp1 = await gmClient.SendAsync(req1);
        Assert.Equal(HttpStatusCode.Created, resp1.StatusCode);
        var created1 = (await resp1.Content.ReadFromJsonAsync<DepartmentDto>())!;

        // 2. Identical retry replays exact response without duplicate insert
        using var req2 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/organization/departments");
        req2.Headers.Add("Idempotency-Key", idempKey);
        req2.Content = JsonContent.Create(payload);
        var resp2 = await gmClient.SendAsync(req2);
        Assert.Equal(HttpStatusCode.Created, resp2.StatusCode);
        Assert.True(resp2.Headers.TryGetValues("X-Idempotent-Replayed", out var replayHeader) && replayHeader.Contains("true"));
        var created2 = (await resp2.Content.ReadFromJsonAsync<DepartmentDto>())!;
        Assert.Equal(created1.Id, created2.Id);

        // 3. Reusing the same Idempotency-Key with a DIFFERENT payload -> 409 Conflict
        using var req3 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/organization/departments");
        req3.Headers.Add("Idempotency-Key", idempKey);
        req3.Content = JsonContent.Create(new CreateDepartmentRequest("IDEMP-2", "بدنه متفاوت", null, null));
        var resp3 = await gmClient.SendAsync(req3);
        Assert.Equal(HttpStatusCode.Conflict, resp3.StatusCode);

        // 4. Auth endpoints MUST NOT be cached in idempotency_records (protects plaintext JWT/Refresh tokens)
        using var authReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login");
        authReq.Headers.Add("Idempotency-Key", "auth-must-not-cache-001");
        authReq.Content = JsonContent.Create(new LoginRequest("gm.idemp", "StrongPass#2026!", "dev-idemp", "Test"));
        var authResp = await anonClient.SendAsync(authReq);
        Assert.Equal(HttpStatusCode.OK, authResp.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var cachedAuth = await db.IdempotencyRecords.AnyAsync(r => r.IdempotencyKey == "auth-must-not-cache-001");
        Assert.False(cachedAuth);
    }

    [Fact]
    public async Task ValidationErrors_And_NotFound_ShouldReturnProblemDetails()
    {
        var client = _factory.CreateClient();
        var gmLogin = await _factory.BootstrapSingleManagerAndLoginAsync(client, "gm.validator", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gmLogin.AccessToken);

        // Invalid DTO -> 400 ValidationProblemDetails
        var invalidResp = await gmClient.PostAsJsonAsync("/api/v1/employees",
            new CreateEmployeeRequest(null, "", "", "123", "not-a-phone", null, null, null, null, null));
        Assert.Equal(HttpStatusCode.BadRequest, invalidResp.StatusCode);
        var problem = await invalidResp.Content.ReadFromJsonAsync<ValidationProblemDetails>();
        Assert.NotNull(problem);
        Assert.NotEmpty(problem!.Errors);

        // Non-existent DepartmentId -> 404 ProblemDetails (not 500 FK error)
        var missingDeptResp = await gmClient.PostAsJsonAsync("/api/v1/employees",
            new CreateEmployeeRequest(null, "تست", "واحد", null, "09121234567", Guid.NewGuid(), null, null, null, null));
        Assert.Equal(HttpStatusCode.NotFound, missingDeptResp.StatusCode);

        // Missing record -> 404 ProblemDetails
        var notFoundResp = await gmClient.GetAsync($"/api/v1/employees/{Guid.NewGuid()}");
        Assert.Equal(HttpStatusCode.NotFound, notFoundResp.StatusCode);
        var notFoundProblem = await notFoundResp.Content.ReadFromJsonAsync<ProblemDetails>();
        Assert.NotNull(notFoundProblem);
        Assert.Equal(404, notFoundProblem!.Status);
    }

    [Fact]
    public void NetworkAccessPolicy_ShouldIgnoreSpoofedForwardedForFromUntrustedPeer()
    {
        var policy = new NetworkAccessPolicyService(Options.Create(new NetworkPolicyOptions
        {
            EnforceFactoryLanForStandardAttendance = true,
            TrustedProxies = ["10.10.0.5/32"],
            FactoryLanCidrs = ["192.168.50.0/24"],
            ManagerVpnCidrs = ["172.20.0.0/16"]
        }));

        // Untrusted public peer trying to spoof Factory LAN IP in X-Forwarded-For -> MUST BE REJECTED
        var spoofed = policy.Evaluate(IPAddress.Parse("203.0.113.45"), "192.168.50.10");
        Assert.Equal(NetworkZone.PublicUntrusted, spoofed.Zone);
        Assert.False(spoofed.IsAllowedForStandardAttendance);
        Assert.False(spoofed.IsViaTrustedProxy);

        // Trusted Reverse Proxy forwarding real Factory LAN client IP -> ALLOWED
        var trustedLan = policy.Evaluate(IPAddress.Parse("10.10.0.5"), "192.168.50.10");
        Assert.Equal(NetworkZone.FactoryInternalNetwork, trustedLan.Zone);
        Assert.True(trustedLan.IsAllowedForStandardAttendance);
        Assert.True(trustedLan.IsViaTrustedProxy);

        // Manager VPN client via Trusted Proxy -> allowed for manager remote access, blocked for standard attendance
        var managerVpn = policy.Evaluate(IPAddress.Parse("10.10.0.5"), "172.20.1.14");
        Assert.Equal(NetworkZone.TrustedVpnGateway, managerVpn.Zone);
        Assert.False(managerVpn.IsAllowedForStandardAttendance);
        Assert.True(managerVpn.IsAllowedForManagerRemoteAccess);
    }

    [Fact]
    public void NetworkAccessPolicy_ShouldFailClosedOnMalformedForwardedFor_AndWalkMultiHopTrustedProxiesRightToLeft()
    {
        var policy = new NetworkAccessPolicyService(Options.Create(new NetworkPolicyOptions
        {
            EnforceFactoryLanForStandardAttendance = true,
            EnforceManagerNetworkPolicy = true,
            TrustedProxies = ["10.10.0.5/32", "10.10.0.6/32"],
            FactoryLanCidrs = ["192.168.50.0/24"],
            ManagerVpnCidrs = ["172.20.0.0/16"]
        }));

        // Spoofed LAN IP on the left with real public client appended on the right -> MUST resolve right-most untrusted IP and block
        var spoofedChain = policy.Evaluate(IPAddress.Parse("10.10.0.5"), "192.168.50.10, 203.0.113.77, 10.10.0.6");
        Assert.Equal(NetworkZone.PublicUntrusted, spoofedChain.Zone);
        Assert.Equal(IPAddress.Parse("203.0.113.77"), spoofedChain.ResolvedClientIp);
        Assert.False(spoofedChain.IsAllowedForStandardAttendance);
        Assert.False(spoofedChain.IsAllowedForManagerRemoteAccess);

        // Malformed hop on the right MUST fail closed instead of skipping to a spoofed LAN IP on the left
        var malformed = policy.Evaluate(IPAddress.Parse("10.10.0.5"), "192.168.50.10, not-a-valid-ip");
        Assert.Equal(NetworkZone.PublicUntrusted, malformed.Zone);
        Assert.Equal("INVALID_FORWARDED_FOR_HEADER", malformed.ReasonCode);
        Assert.False(malformed.IsAllowedForStandardAttendance);
        Assert.False(malformed.IsAllowedForManagerRemoteAccess);

        // Valid Factory LAN client behind two trusted proxies -> allowed
        var validMultiHop = policy.Evaluate(IPAddress.Parse("10.10.0.5"), "203.0.113.5, 192.168.50.25, 10.10.0.6");
        Assert.Equal(NetworkZone.FactoryInternalNetwork, validMultiHop.Zone);
        Assert.Equal(IPAddress.Parse("192.168.50.25"), validMultiHop.ResolvedClientIp);
        Assert.True(validMultiHop.IsAllowedForStandardAttendance);
        Assert.True(validMultiHop.IsAllowedForManagerRemoteAccess);
    }

    [Fact]
    public async Task AuditLogService_ShouldRedactPasswordsOtpTokensAndInlineSecrets_RejectStageOutsideTransaction_AndBlockNestedTransactions()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var auditService = scope.ServiceProvider.GetRequiredService<IAuditLogService>();

        // 1. StageInCurrentTransaction MUST reject calls outside an active database transaction
        var stageEx = Assert.Throws<InvalidOperationException>(() =>
            auditService.StageInCurrentTransaction(new AuditEntryInput(
                ActionType: "TEST_OUTSIDE_TX",
                EntityName: "AttendanceRecord",
                RecordId: "outside-tx-1")));
        Assert.Contains("active database transaction", stageEx.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "TEST_OUTSIDE_TX"));

        // 2. Nested ExecuteInTransactionAsync MUST be rejected and roll back cleanly without leaking staged audits
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            db.ExecuteInTransactionAsync(async innerCt =>
            {
                auditService.StageInCurrentTransaction(new AuditEntryInput(
                    ActionType: "TEST_NESTED_TX_OUTER",
                    EntityName: "AttendanceRecord",
                    RecordId: "nested-1"));
                await db.SaveChangesAsync(innerCt);

                return await db.ExecuteInTransactionAsync(_ => Task.FromResult(Result.Success()), innerCt);
            }));
        Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "TEST_NESTED_TX_OUTER"));

        // 3. Redaction inside a valid transaction MUST scrub Password, OTP, Token, Bearer/JWT, and inline secrets
        const string fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFCUkVTQU4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        var recordId = Guid.NewGuid().ToString();

        var txResult = await db.ExecuteInTransactionAsync(async innerCt =>
        {
            auditService.StageInCurrentTransaction(new AuditEntryInput(
                ActionType: "TEST_REDACTION_ATOMIC",
                EntityName: "AttendanceRecord",
                RecordId: recordId,
                OldValues: new
                {
                    Password = "MyPlainPassword#99",
                    OtpCode = "482910",
                    VerificationCode = "771204",
                    AccessToken = "raw-access-token-xyz",
                    RefreshToken = "raw-refresh-token-xyz",
                    ApiKey = "abresan-api-key-999",
                    ClientSecret = "super-client-secret",
                    SecurityStamp = "stamp-secret-123",
                    SafeField = "شیفت صبح سالن تولید"
                },
                NewValues: new
                {
                    Authorization = $"Bearer {fakeJwt}",
                    Nested = new
                    {
                        UserOtp = "993311",
                        InlineNote = $"توضیح با Bearer myBearerTok123 و otp=654321 و password=SecretValue!1 و jwt {fakeJwt}"
                    },
                    Items = new[] { "مقدار سالم فارسی", "token=InlineArrayToken777" }
                },
                Reason: $"تایید تردد؛ password=ReasonPass#1 otp=112233 Bearer reasonBearer999 {fakeJwt}"));

            await db.SaveChangesAsync(innerCt);
            return Result.Success();
        });

        Assert.True(txResult.IsSuccess);

        var saved = await db.AuditLogs.AsNoTracking()
            .SingleAsync(a => a.ActionType == "TEST_REDACTION_ATOMIC" && a.RecordId == recordId);

        var combined = $"{saved.OldValuesJson}|{saved.NewValuesJson}|{saved.Reason}";

        Assert.DoesNotContain("MyPlainPassword#99", combined);
        Assert.DoesNotContain("482910", combined);
        Assert.DoesNotContain("771204", combined);
        Assert.DoesNotContain("raw-access-token-xyz", combined);
        Assert.DoesNotContain("raw-refresh-token-xyz", combined);
        Assert.DoesNotContain("abresan-api-key-999", combined);
        Assert.DoesNotContain("super-client-secret", combined);
        Assert.DoesNotContain("stamp-secret-123", combined);
        Assert.DoesNotContain("993311", combined);
        Assert.DoesNotContain("myBearerTok123", combined);
        Assert.DoesNotContain("654321", combined);
        Assert.DoesNotContain("SecretValue!1", combined);
        Assert.DoesNotContain("InlineArrayToken777", combined);
        Assert.DoesNotContain("ReasonPass#1", combined);
        Assert.DoesNotContain("112233", combined);
        Assert.DoesNotContain("reasonBearer999", combined);
        Assert.DoesNotContain(fakeJwt, combined);

        Assert.Contains("[REDACTED]", combined);
        Assert.Contains("[REDACTED_JWT]", combined);
        Assert.Contains("تایید تردد", saved.Reason);

        var oldNode = JsonNode.Parse(saved.OldValuesJson!)!;
        var newNode = JsonNode.Parse(saved.NewValuesJson!)!;
        Assert.Equal("شیفت صبح سالن تولید", oldNode["safeField"]?.GetValue<string>());
        Assert.Equal("[REDACTED]", oldNode["password"]?.GetValue<string>());
        Assert.Equal("[REDACTED]", oldNode["otpCode"]?.GetValue<string>());
        Assert.Equal("[REDACTED]", newNode["authorization"]?.GetValue<string>());
        Assert.Equal("[REDACTED]", newNode["nested"]?["userOtp"]?.GetValue<string>());
        Assert.Equal("مقدار سالم فارسی", newNode["items"]?[0]?.GetValue<string>());
    }
}
