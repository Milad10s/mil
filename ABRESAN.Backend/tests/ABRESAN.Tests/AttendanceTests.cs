using System.Net;
using System.Net.Http.Json;
using ABRESAN.Application.DTOs;
using ABRESAN.Domain.Common;
using ABRESAN.Domain.Enums;
using ABRESAN.Infrastructure.Persistence;
using ABRESAN.Tests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace ABRESAN.Tests;

public sealed class AttendanceTests : IAsyncLifetime
{
    private readonly AbresanTestFactory _factory = new();

    public Task InitializeAsync() => _factory.InitializeAsync();
    public Task DisposeAsync() => _factory.DisposeAsync();

    [Fact]
    public async Task CheckIn_And_CheckOut_ShouldUseServerTime_PreventDuplicates_SupportIdempotency_AndWriteAuditLogs()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.att1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken);

        var dept = await CreateDepartmentAsync(gmClient, "ATT-D1", "سالن تولید یک");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.punch1", "09123001001", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken),
            "192.168.50.10");

        // 1. Check-In succeeds from Factory LAN
        var checkInTime = _factory.Clock.UtcNow;
        var checkInResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-checkin-0001", "evt-checkin-0001"));
        Assert.Equal(HttpStatusCode.Created, checkInResp.StatusCode);

        var checkIn = (await checkInResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        Assert.Equal(AttendanceEventType.CheckIn, checkIn.EventType);
        Assert.Equal(AttendanceRecordStatus.Open, checkIn.RecordStatus);
        Assert.Equal(NetworkZone.FactoryInternalNetwork, checkIn.NetworkZone);
        Assert.Equal(ShiftLinkStatus.Unassigned, checkIn.ShiftLinkStatus);
        Assert.Equal(checkInTime, checkIn.ServerRecordedAtUtc);
        Assert.False(checkIn.IsDuplicateReplay);

        // 2. Replaying the exact same IdempotencyKey safely returns the same record without creating a duplicate
        var replayResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-checkin-0001", "evt-checkin-0001"));
        Assert.Equal(HttpStatusCode.OK, replayResp.StatusCode);
        var replay = (await replayResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        Assert.True(replay.IsDuplicateReplay);
        Assert.Equal(checkIn.AttendanceRecordId, replay.AttendanceRecordId);
        Assert.Equal(checkIn.AttendanceEventId, replay.AttendanceEventId);

        // 3. Duplicate check-in with a NEW key while open MUST be rejected (409 Conflict)
        _factory.Clock.Advance(TimeSpan.FromMinutes(10));
        var dupCheckInResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-checkin-0002", "evt-checkin-0002"));
        Assert.Equal(HttpStatusCode.Conflict, dupCheckInResp.StatusCode);

        // 4. Check-Out succeeds after working interval
        _factory.Clock.Advance(TimeSpan.FromHours(8));
        var checkOutTime = _factory.Clock.UtcNow;
        var checkOutResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("idem-checkout-0001", "evt-checkout-0001"));
        Assert.Equal(HttpStatusCode.OK, checkOutResp.StatusCode);

        var checkOut = (await checkOutResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        Assert.Equal(AttendanceEventType.CheckOut, checkOut.EventType);
        Assert.Equal(AttendanceRecordStatus.Completed, checkOut.RecordStatus);
        Assert.Equal(checkIn.AttendanceRecordId, checkOut.AttendanceRecordId);
        Assert.Equal(checkOutTime, checkOut.ServerRecordedAtUtc);

        // 5. Duplicate check-out with a new key MUST be rejected (409 Conflict)
        _factory.Clock.Advance(TimeSpan.FromMinutes(5));
        var dupCheckOutResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("idem-checkout-0002", "evt-checkout-0002"));
        Assert.Equal(HttpStatusCode.Conflict, dupCheckOutResp.StatusCode);

        // 6. Verify AuditLogs recorded both check-in and check-out
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var auditActions = await db.AuditLogs
            .AsNoTracking()
            .Where(a => a.RecordId == checkIn.AttendanceRecordId.ToString())
            .Select(a => a.ActionType)
            .ToListAsync();

        Assert.Contains("ATTENDANCE_CHECK_IN", auditActions);
        Assert.Contains("ATTENDANCE_CHECK_OUT", auditActions);
    }

    [Fact]
    public async Task NetworkPolicy_ShouldRejectUnauthorizedAndSpoofedIps_AndAllowFactoryLanAndManagerVpn()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.net1", "StrongPass#2026!");
        var gmFactoryClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken),
            "192.168.50.2");

        var dept = await CreateDepartmentAsync(gmFactoryClient, "NET-D1", "واحد شبکه");
        var emp = await InviteRegisterAndLoginAsync(gmFactoryClient, anonClient, "emp.net1", "09123001002", SystemRoles.Employee, dept.Id);

        // 1. Public IP with spoofed X-Forwarded-For claiming Factory LAN MUST be rejected (403 Forbidden)
        var spoofedClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken),
            "203.0.113.45");
        spoofedClient.DefaultRequestHeaders.Add("X-Forwarded-For", "192.168.50.99");

        var deniedResp = await spoofedClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-spoofed-0001"));
        Assert.Equal(HttpStatusCode.Forbidden, deniedResp.StatusCode);

        // 2. Manager VPN IP CANNOT be used for standard employee check-in (403 Forbidden)
        var vpnEmpClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken),
            "172.20.1.14");
        var vpnCheckInResp = await vpnEmpClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-vpn-emp-0001"));
        Assert.Equal(HttpStatusCode.Forbidden, vpnCheckInResp.StatusCode);

        // 3. Authorized Factory LAN check-in succeeds
        var lanEmpClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken),
            "192.168.50.25");
        var okPunchResp = await lanEmpClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-lan-ok-0001"));
        Assert.Equal(HttpStatusCode.Created, okPunchResp.StatusCode);
        var punch = (await okPunchResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // 4. Employee submits correction; GM approves remotely via trusted Manager VPN (172.20.1.14 -> 200 OK)
        //    while GM from untrusted public IP (203.0.113.88) is blocked (403 Forbidden)
        var corrResp = await lanEmpClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(punch.AttendanceRecordId, punch.ServerRecordedAtUtc.AddMinutes(-5), null, "خطای ساعت ورود"));
        Assert.Equal(HttpStatusCode.Created, corrResp.StatusCode);
        var correction = (await corrResp.Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;

        var gmPublicClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken),
            "203.0.113.88");
        var gmPublicDeny = await gmPublicClient.PostAsJsonAsync(
            $"/api/v1/attendance/corrections/{correction.Id}/review",
            new AttendanceDecisionRequest(true, "تلاش از اینترنت عمومی"));
        Assert.Equal(HttpStatusCode.Forbidden, gmPublicDeny.StatusCode);

        var gmVpnClient = AbresanTestFactory.WithRemoteIp(
            AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken),
            "172.20.1.14");
        var gmVpnApprove = await gmVpnClient.PostAsJsonAsync(
            $"/api/v1/attendance/corrections/{correction.Id}/review",
            new AttendanceDecisionRequest(true, "تأیید از طریق VPN مجاز مدیران"));
        Assert.Equal(HttpStatusCode.OK, gmVpnApprove.StatusCode);

        // Confirm security denial audit log was recorded
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        Assert.True(await db.AuditLogs.AnyAsync(a => a.ActionType == "ATTENDANCE_NETWORK_DENIED" && a.IsSecurityEvent));
        Assert.True(await db.AuditLogs.AnyAsync(a => a.ActionType == "ATTENDANCE_MANAGER_NETWORK_DENIED" && a.IsSecurityEvent));
    }

    [Fact]
    public async Task EmployeeAndSupervisor_DataIsolation_ShouldBlockCrossEmployeeAndCrossUnitAccess()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.iso1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken);

        var deptA = await CreateDepartmentAsync(gmClient, "ISO-A", "واحد الف");
        var deptB = await CreateDepartmentAsync(gmClient, "ISO-B", "واحد ب");

        var empA = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.iso.a", "09123001011", SystemRoles.Employee, deptA.Id);
        var empB = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.iso.b", "09123001012", SystemRoles.Employee, deptB.Id);
        var supA = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.iso.a", "09123001013", SystemRoles.Supervisor, deptA.Id);

        var empAClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empA.AccessToken), "192.168.50.31");
        var empBClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empB.AccessToken), "192.168.50.32");
        var supAClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), supA.AccessToken), "192.168.50.33");

        var punchA = (await (await empAClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-iso-a-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        var punchB = (await (await empBClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-iso-b-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // 1. Employee A CANNOT view Employee B's record detail, query Employee B's list, or submit correction on Employee B's record
        Assert.Equal(HttpStatusCode.OK, (await empAClient.GetAsync($"/api/v1/attendance/{punchA.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await empAClient.GetAsync($"/api/v1/attendance/{punchB.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await empAClient.GetAsync($"/api/v1/attendance?employeeId={empB.User.EmployeeId}")).StatusCode);

        var crossCorrectionResp = await empAClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(punchB.AttendanceRecordId, punchB.ServerRecordedAtUtc.AddMinutes(-10), null, "تلاش غیرمجاز روی رکورد همکار"));
        Assert.Equal(HttpStatusCode.Forbidden, crossCorrectionResp.StatusCode);

        // 2. Supervisor A CAN view Employee A (same unit) and CANNOT view Employee B (other unit)
        Assert.Equal(HttpStatusCode.OK, (await supAClient.GetAsync($"/api/v1/attendance/{punchA.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await supAClient.GetAsync($"/api/v1/attendance/{punchB.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await supAClient.GetAsync($"/api/v1/attendance?employeeId={empB.User.EmployeeId}")).StatusCode);

        var supList = (await (await supAClient.GetAsync("/api/v1/attendance?page=1&pageSize=50")).Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;
        Assert.Contains(supList.Items, r => r.Id == punchA.AttendanceRecordId);
        Assert.DoesNotContain(supList.Items, r => r.Id == punchB.AttendanceRecordId);
    }

    [Fact]
    public async Task OfflineEventSync_ShouldSeparateClaimedAndServerTime_AndDeduplicateReplayedEvents()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.sync1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken);

        var dept = await CreateDepartmentAsync(gmClient, "SYNC-D1", "واحد آفلاین");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.sync1", "09123001021", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.41");

        var serverNow = _factory.Clock.UtcNow;
        var claimedIn = serverNow.AddHours(-3);
        var claimedOut = serverNow.AddHours(-1);

        var batch = new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("offline-evt-in-001", "offline-idem-in-001", AttendanceEventType.CheckIn, claimedIn),
            new OfflineAttendanceEventItem("offline-evt-out-001", "offline-idem-out-001", AttendanceEventType.CheckOut, claimedOut)
        ]);

        // First sync: both events accepted, device claimed time preserved separately from authoritative server receipt time
        var firstResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", batch);
        Assert.Equal(HttpStatusCode.OK, firstResp.StatusCode);
        var first = (await firstResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;

        Assert.Equal(2, first.TotalReceived);
        Assert.Equal(2, first.SyncedCount);
        Assert.Equal(0, first.DuplicateIgnoredCount);
        Assert.Equal(0, first.RejectedCount);
        Assert.All(first.Results, r =>
        {
            Assert.Equal(AttendanceSyncStatus.SyncedFromOffline, r.SyncStatus);
            Assert.NotEqual(r.DeviceClaimedAtUtc, r.ServerReceivedAtUtc);
            Assert.Equal(serverNow, r.ServerReceivedAtUtc);
        });

        // Replaying the EXACT same offline batch MUST deduplicate without creating duplicate events or records
        _factory.Clock.Advance(TimeSpan.FromMinutes(2));
        var secondResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", batch);
        Assert.Equal(HttpStatusCode.OK, secondResp.StatusCode);
        var second = (await secondResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;

        Assert.Equal(0, second.SyncedCount);
        Assert.Equal(2, second.DuplicateIgnoredCount);
        Assert.All(second.Results, r =>
        {
            Assert.True(r.IsDuplicate);
            Assert.Equal(AttendanceSyncStatus.DuplicateIgnored, r.SyncStatus);
            Assert.Equal(2, r.AttemptCount);
        });

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        Assert.Equal(1, await db.AttendanceRecords.CountAsync(r => r.EmployeeId == emp.User.EmployeeId));
        Assert.Equal(2, await db.AttendanceEvents.CountAsync(e => e.EmployeeId == emp.User.EmployeeId));
    }

    [Fact]
    public async Task CorrectionRequest_And_SingleGeneralManagerApproval_ShouldUpdateRecordAndLogCompleteAuditTrail()
    {
        var anonClient = _factory.CreateClient();

        // Bootstrap TWO General Managers to verify that ANY ONE of the up-to-3 GMs suffices for approval
        using var bootReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/bootstrap/general-managers");
        bootReq.Headers.Add("X-Bootstrap-Secret", _factory.TestBootstrapSecret);
        bootReq.Content = JsonContent.Create(new BootstrapGeneralManagersRequest(
        [
            new BootstrapGeneralManagerInput("gm.corr.one", "09123002001", "gm1@abresan.local", "StrongPass#2026!", "مدیر", "یک", null),
            new BootstrapGeneralManagerInput("gm.corr.two", "09123002002", "gm2@abresan.local", "StrongPass#2026!", "مدیر", "دو", null)
        ]));
        (await anonClient.SendAsync(bootReq)).EnsureSuccessStatusCode();

        var gm1Login = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.corr.one", "StrongPass#2026!", "dev-gm1", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;
        var gm2Login = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.corr.two", "StrongPass#2026!", "dev-gm2", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;

        var gm1Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm1Login.AccessToken), "192.168.50.5");
        var gm2Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm2Login.AccessToken), "172.20.2.5");

        var dept = await CreateDepartmentAsync(gm1Client, "CORR-D1", "واحد اصلاح");
        var emp = await InviteRegisterAndLoginAsync(gm1Client, anonClient, "emp.corr1", "09123002011", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.51");

        var checkIn = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-corr-in-001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(7));
        await empClient.PostAsJsonAsync("/api/v1/attendance/check-out", new AttendancePunchRequest("idem-corr-out-001"));

        var proposedCheckIn = checkIn.ServerRecordedAtUtc.AddMinutes(-20);
        var createCorrResp = await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(checkIn.AttendanceRecordId, proposedCheckIn, null, "تاخیر در اتصال گوشی به وای‌فای سالن"));
        Assert.Equal(HttpStatusCode.Created, createCorrResp.StatusCode);
        var correction = (await createCorrResp.Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;
        Assert.Equal(AttendanceCorrectionStatus.Pending, correction.Status);

        // Employee CANNOT approve their own correction request (403 Forbidden)
        var selfApproveResp = await empClient.PostAsJsonAsync($"/api/v1/attendance/corrections/{correction.Id}/review",
            new AttendanceDecisionRequest(true, "تلاش غیرمجاز"));
        Assert.Equal(HttpStatusCode.Forbidden, selfApproveResp.StatusCode);

        // GM #2 alone approves the correction via Manager VPN
        var approveResp = await gm2Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{correction.Id}/review",
            new AttendanceDecisionRequest(true, "پس از بررسی گزارش نگهبانی تأیید شد"));
        Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);
        var approved = (await approveResp.Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;
        Assert.Equal(AttendanceCorrectionStatus.Approved, approved.Status);
        Assert.Equal("gm.corr.two", approved.ReviewedByManagerUsername);

        // Second review attempt by GM #1 MUST fail with 409 Conflict
        var secondReview = await gm1Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{correction.Id}/review",
            new AttendanceDecisionRequest(false, "تصمیم تکراری"));
        Assert.Equal(HttpStatusCode.Conflict, secondReview.StatusCode);

        // Record detail reflects corrected check-in time, Corrected status, and immutable AttendanceReview
        var detail = (await (await empClient.GetAsync($"/api/v1/attendance/{checkIn.AttendanceRecordId}")).Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Corrected, detail.Status);
        Assert.Equal(proposedCheckIn, detail.CheckInUtc);
        Assert.Single(detail.Reviews);
        Assert.Equal(AttendanceReviewDecision.Approved, detail.Reviews[0].Decision);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var audit = await db.AuditLogs.AsNoTracking()
            .FirstOrDefaultAsync(a => a.ActionType == "ATTENDANCE_CORRECTION_APPROVED" && a.RecordId == checkIn.AttendanceRecordId.ToString());
        Assert.NotNull(audit);
        Assert.NotNull(audit!.OldValuesJson);
        Assert.NotNull(audit.NewValuesJson);
        Assert.Contains("نگهبانی", audit.Reason);
    }

    [Fact]
    public async Task SupervisorTemporaryRegistration_ShouldEnforceUnitScope_AndRequireGeneralManagerApproval()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.temp1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.6");

        var deptA = await CreateDepartmentAsync(gmClient, "TMP-A", "خط تولید الف");
        var deptB = await CreateDepartmentAsync(gmClient, "TMP-B", "خط تولید ب");

        var empA = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.tmp.a", "09123003001", SystemRoles.Employee, deptA.Id);
        var empB = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.tmp.b", "09123003002", SystemRoles.Employee, deptB.Id);
        var supA = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.tmp.a", "09123003003", SystemRoles.Supervisor, deptA.Id);

        var supAClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), supA.AccessToken), "192.168.50.61");

        // 1. Supervisor A CANNOT register temporary attendance for Employee B in Dept B (403 Forbidden)
        var outOfUnitResp = await supAClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(empB.User.EmployeeId!.Value, _factory.Clock.UtcNow.AddHours(-1), null, "تلاش خارج از واحد"));
        Assert.Equal(HttpStatusCode.Forbidden, outOfUnitResp.StatusCode);

        // 2. Supervisor A CAN register temporary attendance for Employee A in Dept A -> Status is PendingManagerApproval
        var tempIn = _factory.Clock.UtcNow.AddHours(-2);
        var tempOut = _factory.Clock.UtcNow;
        var createTempResp = await supAClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(empA.User.EmployeeId!.Value, tempIn, tempOut, "خرابی گوشی کارمند در شیفت صبح", "temp-idem-0001"));
        Assert.Equal(HttpStatusCode.Created, createTempResp.StatusCode);

        var tempRecord = (await createTempResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.True(tempRecord.IsTemporary);
        Assert.True(tempRecord.RequiresManagerApproval);
        Assert.Equal(AttendanceRecordStatus.PendingManagerApproval, tempRecord.Status);
        Assert.Equal(supA.User.Id, tempRecord.RegisteredBySupervisorUserId);

        // 3. Supervisor CANNOT approve their own temporary entry (403 Forbidden)
        var supSelfApprove = await supAClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review",
            new AttendanceDecisionRequest(true, "تلاش غیرمجاز سرپرست"));
        Assert.Equal(HttpStatusCode.Forbidden, supSelfApprove.StatusCode);

        // 4. General Manager approves -> finalized to Completed
        var approveResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review",
            new AttendanceDecisionRequest(true, "تردد موقت اضطراری تأیید شد"));
        Assert.Equal(HttpStatusCode.OK, approveResp.StatusCode);

        var finalized = (await approveResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Completed, finalized.Status);
        Assert.False(finalized.RequiresManagerApproval);
        Assert.Single(finalized.Reviews);
    }

    [Fact]
    public async Task AttendanceRecords_And_Ledgers_ShouldBlockDirectMutationAndHardDeletion()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.immut1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.7");

        var dept = await CreateDepartmentAsync(gmClient, "IMM-D1", "واحد حفاظت داده");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.immut1", "09123004001", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.71");

        var punch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-immut-001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // 1. Direct HTTP PUT, PATCH, and DELETE on attendance records MUST NOT exist (405 MethodNotAllowed)
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await gmClient.DeleteAsync($"/api/v1/attendance/{punch.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await gmClient.PutAsJsonAsync($"/api/v1/attendance/{punch.AttendanceRecordId}", new { })).StatusCode);

        // 2. DbContext AND PostgreSQL triggers MUST block hard-deletion of AttendanceRecord and mutation/deletion of AttendanceEvent
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        var record = await db.AttendanceRecords.SingleAsync(r => r.Id == punch.AttendanceRecordId);
        db.AttendanceRecords.Remove(record);
        await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveChangesAsync());
        db.Entry(record).State = EntityState.Unchanged;

        var ev = await db.AttendanceEvents.SingleAsync(e => e.Id == punch.AttendanceEventId);
        ev.Notes = "Tampered";
        await Assert.ThrowsAsync<InvalidOperationException>(() => db.SaveChangesAsync());
        db.Entry(ev).State = EntityState.Unchanged;

        await Assert.ThrowsAnyAsync<Exception>(() =>
            db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM attendance_records WHERE \"Id\" = {record.Id}"));
        await Assert.ThrowsAnyAsync<Exception>(() =>
            db.Database.ExecuteSqlInterpolatedAsync($"UPDATE attendance_events SET \"Notes\" = 'SQL_TAMPER' WHERE \"Id\" = {ev.Id}"));
        await Assert.ThrowsAnyAsync<Exception>(() =>
            db.Database.ExecuteSqlInterpolatedAsync($"DELETE FROM attendance_events WHERE \"Id\" = {ev.Id}"));
    }

    [Fact]
    public async Task IncompleteAttendance_ShouldFlagOverdueOpenRecordWithoutAutoComplete_AndAllowManagerResolution()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.inc1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.8");

        var dept = await CreateDepartmentAsync(gmClient, "INC-D1", "واحد تردد ناقص");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.inc1", "09123005001", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.81");

        var punch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-inc-001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // Advance server clock by 20 hours (exceeds 16h IncompleteThresholdHours) without check-out
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        // Query incomplete list as General Manager -> auto-flags as Incomplete with CheckOutUtc STILL NULL
        var incompleteResp = await gmClient.GetAsync("/api/v1/attendance/incomplete?page=1&pageSize=20");
        Assert.Equal(HttpStatusCode.OK, incompleteResp.StatusCode);
        var incompleteList = (await incompleteResp.Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;

        var flagged = Assert.Single(incompleteList.Items, r => r.Id == punch.AttendanceRecordId);
        Assert.Equal(AttendanceRecordStatus.Incomplete, flagged.Status);
        Assert.True(flagged.IsIncompleteFlagged);
        Assert.Null(flagged.CheckOutUtc); // NEVER auto-completed!

        // General Manager resolves the incomplete attendance with verified checkout time
        var verifiedCheckout = punch.ServerRecordedAtUtc.AddHours(8);
        var resolveResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/{punch.AttendanceRecordId}/resolve-incomplete",
            new ResolveIncompleteAttendanceRequest(verifiedCheckout, "بر اساس گزارش خروج نگهبانی ساعت خروج ثبت شد"));
        Assert.Equal(HttpStatusCode.OK, resolveResp.StatusCode);

        var resolved = (await resolveResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Corrected, resolved.Status);
        Assert.Equal(verifiedCheckout, resolved.CheckOutUtc);
        Assert.False(resolved.IsIncompleteFlagged);
        Assert.Single(resolved.Reviews);
        Assert.Equal(AttendanceReviewType.IncompleteRecordResolution, resolved.Reviews[0].ReviewType);
    }

    [Fact]
    public async Task BiometricVerification_ShouldReportUnavailableHonestly_AndDeviceRegistrationShouldWork()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.bio1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.9");

        // Register future-ready terminal metadata (no raw biometrics stored)
        var devResp = await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("KIOSK-GATE-01", "ترمینال ورودی اصلی", AttendanceDeviceKind.FactoryKioskTerminal, DevicePlatform.AndroidEmployee, "درب ورودی ۱", true, true, false, null));
        Assert.Equal(HttpStatusCode.Created, devResp.StatusCode);

        // Requesting FaceWithLiveness when no real biometric engine is connected MUST return 503 ServiceUnavailable
        var dept = await CreateDepartmentAsync(gmClient, "BIO-D1", "واحد تست بیومتریک");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.bio1", "09123006001", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.91");

        var bioPunchResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("idem-bio-001", "evt-bio-001", "KIOSK-GATE-01", AttendanceVerificationMethod.FaceWithLiveness));
        Assert.Equal(HttpStatusCode.ServiceUnavailable, bioPunchResp.StatusCode);
    }

    [Fact]
    public async Task ConcurrentCheckIn_WithDifferentIdempotencyKeys_ShouldCreateSingleOpenRecord_AndRejectCompetitorsWithConflict()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.race1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.11");

        var dept = await CreateDepartmentAsync(gmClient, "RACE-D1", "واحد تست همزمانی ۱");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.race1", "09123007001", SystemRoles.Employee, dept.Id);

        // Launch two concurrent check-in HTTP requests with DIFFERENT IdempotencyKeys for the exact same employee
        var client1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.101");
        var client2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.102");

        var task1 = client1.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("race-diff-key-0001", "race-diff-evt-0001"));
        var task2 = client2.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("race-diff-key-0002", "race-diff-evt-0002"));

        var responses = await Task.WhenAll(task1, task2);

        // Exactly ONE request must succeed (201 Created) and the competing request MUST fail cleanly with 409 Conflict (never 500)
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Conflict);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var openCount = await db.AttendanceRecords.CountAsync(r => r.EmployeeId == emp.User.EmployeeId && r.Status == AttendanceRecordStatus.Open);
        var totalRecords = await db.AttendanceRecords.CountAsync(r => r.EmployeeId == emp.User.EmployeeId);
        var totalEvents = await db.AttendanceEvents.CountAsync(e => e.EmployeeId == emp.User.EmployeeId);

        Assert.Equal(1, openCount);
        Assert.Equal(1, totalRecords);
        Assert.Equal(1, totalEvents);
    }

    [Fact]
    public async Task ConcurrentCheckIn_WithSameIdempotencyKey_ShouldReturnConsistentIdempotentResponses_WithoutDuplicatesOrErrors()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.race2", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.12");

        var dept = await CreateDepartmentAsync(gmClient, "RACE-D2", "واحد تست همزمانی ۲");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.race2", "09123007002", SystemRoles.Employee, dept.Id);

        // Launch two concurrent check-in HTTP requests carrying the EXACT SAME IdempotencyKey & ClientEventId
        var client1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.103");
        var client2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.104");

        var sharedPayload = new AttendancePunchRequest("race-same-key-0001", "race-same-evt-0001");
        var task1 = client1.PostAsJsonAsync("/api/v1/attendance/check-in", sharedPayload);
        var task2 = client2.PostAsJsonAsync("/api/v1/attendance/check-in", sharedPayload);

        var responses = await Task.WhenAll(task1, task2);

        // One request creates (201 Created), the concurrent duplicate receives an idempotent replay (200 OK) — zero 409 or 500 errors
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.Created);
        Assert.Single(responses, r => r.StatusCode == HttpStatusCode.OK);

        var body1 = (await responses[0].Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        var body2 = (await responses[1].Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        Assert.Equal(body1.AttendanceRecordId, body2.AttendanceRecordId);
        Assert.Equal(body1.AttendanceEventId, body2.AttendanceEventId);
        Assert.True(body1.IsDuplicateReplay ^ body2.IsDuplicateReplay);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        Assert.Equal(1, await db.AttendanceRecords.CountAsync(r => r.EmployeeId == emp.User.EmployeeId));
        Assert.Equal(1, await db.AttendanceEvents.CountAsync(e => e.EmployeeId == emp.User.EmployeeId));
    }

    [Fact]
    public async Task AttendanceRecords_PartialUniqueIndex_ShouldEnforceSingleOpenRecordPerEmployeeAtDatabaseLevel()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.ux1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.13");

        var dept = await CreateDepartmentAsync(gmClient, "UX-D1", "واحد قید یکتا");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.ux1", "09123007003", SystemRoles.Employee, dept.Id);
        var employeeId = emp.User.EmployeeId!.Value;

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var now = DateTimeOffset.UtcNow;

        // First Open record succeeds
        db.AttendanceRecords.Add(new ABRESAN.Domain.Entities.AttendanceRecord
        {
            EmployeeId = employeeId,
            AttendanceDateIran = DateOnly.FromDateTime(now.UtcDateTime),
            CheckInUtc = now,
            Status = AttendanceRecordStatus.Open,
            CreatedAtUtc = now
        });
        await db.SaveChangesAsync();

        // A second simultaneous Open record for the same employee MUST violate UX_attendance_records_single_open_per_employee
        db.AttendanceRecords.Add(new ABRESAN.Domain.Entities.AttendanceRecord
        {
            EmployeeId = employeeId,
            AttendanceDateIran = DateOnly.FromDateTime(now.UtcDateTime),
            CheckInUtc = now.AddMinutes(1),
            Status = AttendanceRecordStatus.Open,
            CreatedAtUtc = now.AddMinutes(1)
        });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
    }

    [Fact]
    public async Task OfflineSync_Phase1_ShouldUseClaimedTimeOnRecord_PreserveServerReceiptTime_EnforceBoundsCooldownAndOverdueCheckoutWithAudit()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.syncp1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.14");

        var dept = await CreateDepartmentAsync(gmClient, "SYNCP1-D1", "واحد همگامسازی فاز ۱");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.syncp1", "09123008001", SystemRoles.Employee, dept.Id);
        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.111");

        // 1. Valid offline batch: CheckIn (-3h) & CheckOut (-1h) synced together at serverNow
        var serverNow = _factory.Clock.UtcNow;
        var claimedIn = serverNow.AddHours(-3);
        var claimedOut = serverNow.AddHours(-1);

        var batchResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("p1-evt-in-001", "p1-idem-in-001", AttendanceEventType.CheckIn, claimedIn),
            new OfflineAttendanceEventItem("p1-evt-out-001", "p1-idem-out-001", AttendanceEventType.CheckOut, claimedOut)
        ]));
        Assert.Equal(HttpStatusCode.OK, batchResp.StatusCode);
        var batchBody = (await batchResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;
        Assert.Equal(2, batchBody.SyncedCount);
        Assert.Equal(0, batchBody.RejectedCount);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var rec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.EmployeeId == emp.User.EmployeeId);
            Assert.Equal(AttendanceRecordStatus.Completed, rec.Status);
            Assert.Equal(claimedIn, rec.CheckInUtc);
            Assert.Equal(claimedOut, rec.CheckOutUtc);
            Assert.Equal(claimedIn, rec.CheckInClaimedDeviceUtc);
            Assert.Equal(claimedOut, rec.CheckOutClaimedDeviceUtc);
            Assert.NotEqual(rec.CheckInUtc, rec.CheckOutUtc);

            var events = await db.AttendanceEvents.AsNoTracking().Where(e => e.AttendanceRecordId == rec.Id).ToListAsync();
            Assert.Equal(2, events.Count);
            Assert.All(events, e => Assert.Equal(serverNow, e.ServerRecordedAtUtc));

            var syncRows = await db.AttendanceSyncRecords.AsNoTracking().Where(s => s.EmployeeId == emp.User.EmployeeId).ToListAsync();
            Assert.All(syncRows, s => Assert.Equal(serverNow, s.ServerReceivedAtUtc));
        }

        // 2. Invalid bounds (future > 5m, expired > 14d), cooldown violation (<60s), and invalid checkout ordering (<= check-in)
        _factory.Clock.Advance(TimeSpan.FromHours(1));
        var now2 = _factory.Clock.UtcNow;
        var validIn2 = now2.AddMinutes(-10);

        var boundsResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("p1-evt-future-01", "p1-idem-future-01", AttendanceEventType.CheckIn, now2.AddMinutes(10)),
            new OfflineAttendanceEventItem("p1-evt-old-01", "p1-idem-old-01", AttendanceEventType.CheckIn, now2.AddDays(-15)),
            new OfflineAttendanceEventItem("p1-evt-in-002", "p1-idem-in-002", AttendanceEventType.CheckIn, validIn2),
            new OfflineAttendanceEventItem("p1-evt-cooldown-01", "p1-idem-cooldown-01", AttendanceEventType.CheckIn, validIn2.AddSeconds(20)),
            new OfflineAttendanceEventItem("p1-evt-badout-01", "p1-idem-badout-01", AttendanceEventType.CheckOut, validIn2)
        ]));
        Assert.Equal(HttpStatusCode.OK, boundsResp.StatusCode);
        var boundsBody = (await boundsResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;
        Assert.Equal(1, boundsBody.SyncedCount);
        Assert.Equal(4, boundsBody.RejectedCount);
        Assert.Equal(AttendanceSyncStatus.SyncRejected, boundsBody.Results.Single(r => r.ClientEventId == "p1-evt-future-01").SyncStatus);
        Assert.Equal(AttendanceSyncStatus.SyncRejected, boundsBody.Results.Single(r => r.ClientEventId == "p1-evt-old-01").SyncStatus);
        Assert.Equal(AttendanceSyncStatus.SyncRejected, boundsBody.Results.Single(r => r.ClientEventId == "p1-evt-cooldown-01").SyncStatus);
        Assert.Equal(AttendanceSyncStatus.SyncRejected, boundsBody.Results.Single(r => r.ClientEventId == "p1-evt-badout-01").SyncStatus);
        var openRecordId = boundsBody.Results.Single(r => r.ClientEventId == "p1-evt-in-002").AttendanceRecordId!.Value;

        // 3. Overdue open record (20h later) + offline CheckOut -> MUST flag Incomplete, write AuditLog, and reject silent close
        _factory.Clock.Advance(TimeSpan.FromHours(20));
        var overdueOutTime = _factory.Clock.UtcNow.AddMinutes(-5);
        var overdueOutResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("p1-evt-overdue-out", "p1-idem-overdue-out", AttendanceEventType.CheckOut, overdueOutTime)
        ]));
        Assert.Equal(HttpStatusCode.OK, overdueOutResp.StatusCode);
        var overdueOutBody = (await overdueOutResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;
        Assert.Equal(0, overdueOutBody.SyncedCount);
        Assert.Equal(1, overdueOutBody.RejectedCount);
        Assert.Equal(AttendanceSyncStatus.SyncRejected, overdueOutBody.Results[0].SyncStatus);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var overdueRec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == openRecordId);
            Assert.Equal(AttendanceRecordStatus.Incomplete, overdueRec.Status);
            Assert.True(overdueRec.IsIncompleteFlagged);
            Assert.Null(overdueRec.CheckOutUtc);

            Assert.True(await db.AuditLogs.AsNoTracking().AnyAsync(a =>
                a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" &&
                a.RecordId == openRecordId.ToString()));
        }

        // 4. Overdue open record + offline CheckIn -> flags stale open record as Incomplete with AuditLog, and opens new record
        var staleInTime = _factory.Clock.UtcNow;
        var openResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("p1-evt-in-003", "p1-idem-in-003", AttendanceEventType.CheckIn, staleInTime)
        ]));
        Assert.Equal(HttpStatusCode.OK, openResp.StatusCode);
        var staleRecordId = (await openResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!.Results[0].AttendanceRecordId!.Value;

        _factory.Clock.Advance(TimeSpan.FromHours(20));
        var nextInResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("p1-evt-in-004", "p1-idem-in-004", AttendanceEventType.CheckIn, _factory.Clock.UtcNow)
        ]));
        Assert.Equal(HttpStatusCode.OK, nextInResp.StatusCode);
        var nextInBody = (await nextInResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;
        Assert.Equal(1, nextInBody.SyncedCount);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var staleRec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == staleRecordId);
            Assert.Equal(AttendanceRecordStatus.Incomplete, staleRec.Status);
            Assert.True(await db.AuditLogs.AsNoTracking().AnyAsync(a =>
                a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" &&
                a.RecordId == staleRecordId.ToString()));
        }
    }

    [Fact]
    public async Task NetworkPolicy_MultipleForwardedForHeaders_ShouldPreventSpoofingThroughTrustedProxy()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.xff1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.15");

        var dept = await CreateDepartmentAsync(gmClient, "XFF-D1", "واحد تست پروکسی");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.xff1", "09123008002", SystemRoles.Employee, dept.Id);

        // 1. Trusted proxy (127.0.0.1) receives TWO X-Forwarded-For headers: spoofed LAN first, real public IP second -> MUST be 403 Forbidden
        var proxyClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "127.0.0.1");
        using (var spoofReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/attendance/check-in"))
        {
            spoofReq.Headers.TryAddWithoutValidation("X-Forwarded-For", new[] { "192.168.50.99", "203.0.113.77" });
            spoofReq.Content = JsonContent.Create(new AttendancePunchRequest("idem-multi-xff-spoof-01"));
            var spoofResp = await proxyClient.SendAsync(spoofReq);
            Assert.Equal(HttpStatusCode.Forbidden, spoofResp.StatusCode);
        }

        // 2. Trusted proxy receives malformed second X-Forwarded-For header -> MUST fail closed (403 Forbidden)
        using (var malformedReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/attendance/check-in"))
        {
            malformedReq.Headers.TryAddWithoutValidation("X-Forwarded-For", new[] { "192.168.50.99", "not-an-ip" });
            malformedReq.Content = JsonContent.Create(new AttendancePunchRequest("idem-multi-xff-bad-01"));
            var malformedResp = await proxyClient.SendAsync(malformedReq);
            Assert.Equal(HttpStatusCode.Forbidden, malformedResp.StatusCode);
        }

        // 3. Trusted proxy appends real Factory LAN IP in second header -> MUST succeed (201 Created)
        using (var validReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/attendance/check-in"))
        {
            validReq.Headers.TryAddWithoutValidation("X-Forwarded-For", new[] { "203.0.113.77", "192.168.50.25" });
            validReq.Content = JsonContent.Create(new AttendancePunchRequest("idem-multi-xff-ok-01"));
            var validResp = await proxyClient.SendAsync(validReq);
            Assert.Equal(HttpStatusCode.Created, validResp.StatusCode);
            var body = (await validResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
            Assert.Equal("192.168.50.25", body.ResolvedClientIp);
            Assert.Equal(NetworkZone.FactoryInternalNetwork, body.NetworkZone);
        }
    }

    [Fact]
    public async Task TemporaryAttendance_ShouldEnforceFactoryLanForSupervisor_AndLanOrVpnForGeneralManager()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.tmpnet", "StrongPass#2026!");
        var gmLanClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.16");

        var dept = await CreateDepartmentAsync(gmLanClient, "TMPNET-D1", "واحد تست شبکه موقت");
        var emp = await InviteRegisterAndLoginAsync(gmLanClient, anonClient, "emp.tmpnet", "09123008003", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmLanClient, anonClient, "sup.tmpnet", "09123008004", SystemRoles.Supervisor, dept.Id);

        var tempIn = _factory.Clock.UtcNow.AddHours(-2);
        var tempOut = _factory.Clock.UtcNow.AddHours(-1);

        // 1. Supervisor from Public IP -> 403 Forbidden
        var supPublicClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "203.0.113.55");
        var supPublicResp = await supPublicClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, tempIn, tempOut, "تلاش سرپرست از اینترنت عمومی", "tmpnet-sup-pub-01"));
        Assert.Equal(HttpStatusCode.Forbidden, supPublicResp.StatusCode);

        // 2. Supervisor from Manager VPN -> 403 Forbidden (Supervisors are restricted to Factory LAN only)
        var supVpnClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "172.20.1.14");
        var supVpnResp = await supVpnClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, tempIn, tempOut, "تلاش سرپرست از VPN مدیران", "tmpnet-sup-vpn-01"));
        Assert.Equal(HttpStatusCode.Forbidden, supVpnResp.StatusCode);

        // 3. Supervisor from Factory LAN -> 201 Created
        var supLanClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.61");
        var supLanResp = await supLanClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, tempIn, tempOut, "ثبت موقت سرپرست از شبکه کارخانه", "tmpnet-sup-lan-01"));
        Assert.Equal(HttpStatusCode.Created, supLanResp.StatusCode);

        // 4. GM from Public IP -> 403 Forbidden
        var gmPublicClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "203.0.113.55");
        var gmPublicResp = await gmPublicClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, tempIn.AddDays(-1), tempOut.AddDays(-1), "تلاش مدیر از اینترنت عمومی", "tmpnet-gm-pub-01"));
        Assert.Equal(HttpStatusCode.Forbidden, gmPublicResp.StatusCode);

        // 5. GM from Manager VPN -> 201 Created
        var gmVpnClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "172.20.1.14");
        var gmVpnResp = await gmVpnClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, tempIn.AddDays(-1), tempOut.AddDays(-1), "ثبت موقت مدیر از VPN مجاز", "tmpnet-gm-vpn-01"));
        Assert.Equal(HttpStatusCode.Created, gmVpnResp.StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        var denialCount = await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_TEMPORARY_NETWORK_DENIED" && a.IsSecurityEvent);
        Assert.Equal(3, denialCount);
    }

    [Fact]
    public async Task IncompleteAttendance_GetShouldBeStrictlyReadOnly_AndPostDetectShouldBeGeneralManagerOnly()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.incro", "StrongPass#2026!");
        var gmLanClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.17");

        var deptA = await CreateDepartmentAsync(gmLanClient, "INCRO-A", "واحد ناقص الف");
        var deptB = await CreateDepartmentAsync(gmLanClient, "INCRO-B", "واحد ناقص ب");

        var empA = await InviteRegisterAndLoginAsync(gmLanClient, anonClient, "emp.incro.a", "09123008005", SystemRoles.Employee, deptA.Id);
        var empB = await InviteRegisterAndLoginAsync(gmLanClient, anonClient, "emp.incro.b", "09123008006", SystemRoles.Employee, deptB.Id);
        var supA = await InviteRegisterAndLoginAsync(gmLanClient, anonClient, "sup.incro.a", "09123008007", SystemRoles.Supervisor, deptA.Id);

        var empAClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empA.AccessToken), "192.168.50.121");
        var empBClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empB.AccessToken), "192.168.50.122");
        var supAClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), supA.AccessToken), "192.168.50.123");

        var punchA = (await (await empAClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-incro-a-01"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        var punchB = (await (await empBClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-incro-b-01"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        _factory.Clock.Advance(TimeSpan.FromHours(20));

        // 1. Supervisor calls GET /incomplete -> sees ONLY Dept A's overdue record and mutates ZERO database rows
        var supGetResp = await supAClient.GetAsync("/api/v1/attendance/incomplete?page=1&pageSize=20");
        Assert.Equal(HttpStatusCode.OK, supGetResp.StatusCode);
        var supList = (await supGetResp.Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;
        Assert.Contains(supList.Items, r => r.Id == punchA.AttendanceRecordId && r.Status == AttendanceRecordStatus.Incomplete);
        Assert.DoesNotContain(supList.Items, r => r.Id == punchB.AttendanceRecordId);

        // 2. GM calls GET /incomplete -> sees BOTH overdue records and STILL mutates ZERO database rows
        var gmGetResp = await gmLanClient.GetAsync("/api/v1/attendance/incomplete?page=1&pageSize=20");
        Assert.Equal(HttpStatusCode.OK, gmGetResp.StatusCode);
        var gmList = (await gmGetResp.Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;
        Assert.Contains(gmList.Items, r => r.Id == punchA.AttendanceRecordId);
        Assert.Contains(gmList.Items, r => r.Id == punchB.AttendanceRecordId);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var recA = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == punchA.AttendanceRecordId);
            var recB = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == punchB.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Open, recA.Status);
            Assert.False(recA.IsIncompleteFlagged);
            Assert.Equal(AttendanceRecordStatus.Open, recB.Status);
            Assert.False(recB.IsIncompleteFlagged);
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED"));
        }

        // 3. Supervisor CANNOT call POST /incomplete/detect (403 Forbidden)
        Assert.Equal(HttpStatusCode.Forbidden, (await supAClient.PostAsync("/api/v1/attendance/incomplete/detect", null)).StatusCode);

        // 4. GM from Public IP CANNOT call POST /incomplete/detect (403 Forbidden)
        var gmPublicClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "203.0.113.88");
        Assert.Equal(HttpStatusCode.Forbidden, (await gmPublicClient.PostAsync("/api/v1/attendance/incomplete/detect", null)).StatusCode);

        // 5. GM from Manager VPN calls POST /incomplete/detect -> persists Incomplete status and writes AuditLogs
        var gmVpnClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "172.20.2.10");
        var detectResp = await gmVpnClient.PostAsync("/api/v1/attendance/incomplete/detect", null);
        Assert.Equal(HttpStatusCode.OK, detectResp.StatusCode);
        var detected = (await detectResp.Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        Assert.Equal(2, detected.FlaggedCount);
        Assert.Contains(punchA.AttendanceRecordId, detected.FlaggedRecordIds);
        Assert.Contains(punchB.AttendanceRecordId, detected.FlaggedRecordIds);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var recA = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == punchA.AttendanceRecordId);
            var recB = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == punchB.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Incomplete, recA.Status);
            Assert.True(recA.IsIncompleteFlagged);
            Assert.Equal(AttendanceRecordStatus.Incomplete, recB.Status);
            Assert.True(recB.IsIncompleteFlagged);
            Assert.Equal(2, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED"));
        }
    }

    [Fact]
    public async Task SupervisorScope_ShouldRestrictToExplicitAssignments_AndFallbackToWorkGroupBeforeDepartment()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.scope1", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.18");

        var dept = await CreateDepartmentAsync(gmClient, "SCP-D1", "سالن بزرگ تولید");

        // Register explicit supervisor belonging to dept (later assigned ONLY as supervisor of WG1)
        var supExplicit = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.explicit", "09123008010", SystemRoles.Supervisor, dept.Id);
        var wg1 = await CreateWorkGroupAsync(gmClient, "SCP-WG1", "گروه کاری ۱", dept.Id, supExplicit.User.EmployeeId);
        var wg2 = await CreateWorkGroupAsync(gmClient, "SCP-WG2", "گروه کاری ۲", dept.Id, null);

        var empWg1 = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.wg1", "09123008011", SystemRoles.Employee, dept.Id, wg1.Id);
        var empWg2 = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.wg2", "09123008012", SystemRoles.Employee, dept.Id, wg2.Id);

        // Register fallback supervisor belonging to (dept, wg2) with NO explicit SupervisorEmployeeId assignment
        var supFallback = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.fallback", "09123008013", SystemRoles.Supervisor, dept.Id, wg2.Id);

        var empWg1Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empWg1.AccessToken), "192.168.50.131");
        var empWg2Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empWg2.AccessToken), "192.168.50.132");
        var supExplicitClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), supExplicit.AccessToken), "192.168.50.133");
        var supFallbackClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), supFallback.AccessToken), "192.168.50.134");

        var punchWg1 = (await (await empWg1Client.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-scp-wg1-01"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        var punchWg2 = (await (await empWg2Client.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-scp-wg2-01"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // 1. supExplicit is explicitly assigned to WG1 ONLY -> MUST NOT inherit all of dept (cannot access empWg2 in same dept)
        Assert.Equal(HttpStatusCode.OK, (await supExplicitClient.GetAsync($"/api/v1/attendance/{punchWg1.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await supExplicitClient.GetAsync($"/api/v1/attendance/{punchWg2.AttendanceRecordId}")).StatusCode);

        var expList = (await (await supExplicitClient.GetAsync("/api/v1/attendance?page=1&pageSize=50")).Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;
        Assert.Contains(expList.Items, r => r.Id == punchWg1.AttendanceRecordId);
        Assert.DoesNotContain(expList.Items, r => r.Id == punchWg2.AttendanceRecordId);

        var expTempDenied = await supExplicitClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(empWg2.User.EmployeeId!.Value, _factory.Clock.UtcNow.AddHours(-2), _factory.Clock.UtcNow.AddHours(-1), "تلاش ثبت موقت برای گروه دیگر در همان واحد", "idem-scp-temp-deny"));
        Assert.Equal(HttpStatusCode.Forbidden, expTempDenied.StatusCode);

        var expTempAllowed = await supExplicitClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(empWg1.User.EmployeeId!.Value, _factory.Clock.UtcNow.AddHours(-2), _factory.Clock.UtcNow.AddHours(-1), "ثبت موقت مجاز برای گروه کاری منصوب‌شده", "idem-scp-temp-ok"));
        Assert.Equal(HttpStatusCode.Created, expTempAllowed.StatusCode);

        // 2. supFallback has no explicit assignment -> falls back to WorkGroupId (WG2) BEFORE DepartmentId (cannot access empWg1)
        Assert.Equal(HttpStatusCode.OK, (await supFallbackClient.GetAsync($"/api/v1/attendance/{punchWg2.AttendanceRecordId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await supFallbackClient.GetAsync($"/api/v1/attendance/{punchWg1.AttendanceRecordId}")).StatusCode);

        var fbList = (await (await supFallbackClient.GetAsync("/api/v1/attendance?page=1&pageSize=50")).Content.ReadFromJsonAsync<PagedResult<AttendanceRecordSummaryDto>>())!;
        Assert.Contains(fbList.Items, r => r.Id == punchWg2.AttendanceRecordId);
        Assert.DoesNotContain(fbList.Items, r => r.Id == punchWg1.AttendanceRecordId);
    }

    [Fact]
    public async Task TemporaryAttendanceReview_WithoutCheckOut_WhenOpenRecordExists_ShouldReturnConflictWithout500_AndPreserveIntegrity()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.tmpopen", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.19");

        var dept = await CreateDepartmentAsync(gmClient, "TMPOPEN-D1", "واحد تعارض تردد باز");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.tmpopen", "09123009001", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.tmpopen", "09123009002", SystemRoles.Supervisor, dept.Id);

        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.141");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.142");

        // Employee already has an active Open record
        var openCheckInResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-tmpopen-in-01"));
        Assert.Equal(HttpStatusCode.Created, openCheckInResp.StatusCode);

        // Supervisor registers temporary attendance WITHOUT CheckOutUtc
        var tempNoOutResp = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddMinutes(-30),
                null,
                "تردد موقت بدون خروج در زمان وجود تردد باز",
                "idem-tmpopen-noout-01"));
        Assert.Equal(HttpStatusCode.Created, tempNoOutResp.StatusCode);
        var tempNoOut = (await tempNoOutResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.PendingManagerApproval, tempNoOut.Status);

        // GM approval of temporary attendance without CheckOutUtc MUST return 409 Conflict (NOT 500)
        var approveConflictResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempNoOut.Id}/review",
            new AttendanceDecisionRequest(true, "تلاش تأیید هنگام وجود تردد باز"));
        Assert.Equal(HttpStatusCode.Conflict, approveConflictResp.StatusCode);

        // Verify data integrity: temporary record remains PendingManagerApproval with 0 reviews
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var reloaded = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == tempNoOut.Id);
            Assert.Equal(AttendanceRecordStatus.PendingManagerApproval, reloaded.Status);
            Assert.True(reloaded.RequiresManagerApproval);
            Assert.Equal(0, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == tempNoOut.Id));
        }

        // GM rejection of the same temporary record succeeds cleanly
        var rejectResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempNoOut.Id}/review",
            new AttendanceDecisionRequest(false, "به‌دلیل وجود تردد باز فعال رد شد"));
        Assert.Equal(HttpStatusCode.OK, rejectResp.StatusCode);
        var rejected = (await rejectResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Rejected, rejected.Status);

        // Temporary attendance WITH CheckOutUtc can still be approved to Completed even while Open record exists
        var tempWithOutResp = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddDays(-1).AddHours(-4),
                _factory.Clock.UtcNow.AddDays(-1).AddHours(-1),
                "تردد موقت کامل روز قبل",
                "idem-tmpopen-with-out-01"));
        Assert.Equal(HttpStatusCode.Created, tempWithOutResp.StatusCode);
        var tempWithOut = (await tempWithOutResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        var approveCompletedResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempWithOut.Id}/review",
            new AttendanceDecisionRequest(true, "تأیید تردد موقت کامل"));
        Assert.Equal(HttpStatusCode.OK, approveCompletedResp.StatusCode);
        var approvedCompleted = (await approveCompletedResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Completed, approvedCompleted.Status);

        // Once employee closes their Open record, a new temporary attendance without CheckOutUtc approves cleanly to Open
        var tempNoOut2Resp = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddMinutes(-10),
                null,
                "تردد موقت بدون خروج پس از بسته شدن تردد قبلی",
                "idem-tmpopen-noout-02"));
        Assert.Equal(HttpStatusCode.Created, tempNoOut2Resp.StatusCode);
        var tempNoOut2 = (await tempNoOut2Resp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        _factory.Clock.Advance(TimeSpan.FromMinutes(15));
        var closeOpenResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out", new AttendancePunchRequest("idem-tmpopen-out-01"));
        Assert.Equal(HttpStatusCode.OK, closeOpenResp.StatusCode);

        var approveNowOpenResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempNoOut2.Id}/review",
            new AttendanceDecisionRequest(true, "پس از ثبت خروج قبلی تأیید شد"));
        Assert.Equal(HttpStatusCode.OK, approveNowOpenResp.StatusCode);
        var approvedNowOpen = (await approveNowOpenResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(AttendanceRecordStatus.Open, approvedNowOpen.Status);
    }

    [Fact]
    public async Task CorrectionRequest_PartialUniqueIndex_And_ConcurrentSubmission_ShouldAllowOnlySinglePendingRequest()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.corrp2", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.20");

        var dept = await CreateDepartmentAsync(gmClient, "CORRP2-D1", "واحد هم‌زمانی اصلاح");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.corrp2", "09123009003", SystemRoles.Employee, dept.Id);
        var empClient1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.143");
        var empClient2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.144");

        var checkIn = (await (await empClient1.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-corrp2-in"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(6));
        await empClient1.PostAsJsonAsync("/api/v1/attendance/check-out", new AttendancePunchRequest("idem-corrp2-out"));

        var req1 = new CreateAttendanceCorrectionRequest(checkIn.AttendanceRecordId, checkIn.ServerRecordedAtUtc.AddMinutes(-15), null, "درخواست اصلاح هم‌زمان اول");
        var req2 = new CreateAttendanceCorrectionRequest(checkIn.AttendanceRecordId, checkIn.ServerRecordedAtUtc.AddMinutes(-10), null, "درخواست اصلاح هم‌زمان دوم");

        // 1. Two concurrent correction requests on the same record -> exactly ONE 201 Created and ONE 409 Conflict
        var t1 = empClient1.PostAsJsonAsync("/api/v1/attendance/corrections", req1);
        var t2 = empClient2.PostAsJsonAsync("/api/v1/attendance/corrections", req2);
        var responses = await Task.WhenAll(t1, t2);
        var statuses = responses.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray();

        Assert.Equal([HttpStatusCode.Created, HttpStatusCode.Conflict], statuses);

        Guid pendingCorrectionId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var pendingList = await db.AttendanceCorrectionRequests
                .AsNoTracking()
                .Where(c => c.AttendanceRecordId == checkIn.AttendanceRecordId && c.Status == AttendanceCorrectionStatus.Pending)
                .ToListAsync();
            Assert.Single(pendingList);
            pendingCorrectionId = pendingList[0].Id;

            // 2. Database-level partial unique index MUST reject a second Pending row for the same AttendanceRecordId
            db.AttendanceCorrectionRequests.Add(new ABRESAN.Domain.Entities.AttendanceCorrectionRequest
            {
                AttendanceRecordId = checkIn.AttendanceRecordId,
                EmployeeId = emp.User.EmployeeId!.Value,
                RequestedByUserId = emp.User.Id,
                OriginalCheckInUtc = checkIn.ServerRecordedAtUtc,
                ProposedCheckInUtc = checkIn.ServerRecordedAtUtc.AddMinutes(-5),
                Reason = "تست مستقیم قید یکتای جزئی در PostgreSQL",
                Status = AttendanceCorrectionStatus.Pending,
                RequestedAtUtc = DateTimeOffset.UtcNow,
                CreatedAtUtc = DateTimeOffset.UtcNow
            });

            var dbEx = await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync());
            var pgEx = Assert.IsAssignableFrom<System.Data.Common.DbException>(dbEx.InnerException);
            Assert.Equal("23505", pgEx.SqlState);
        }

        // 3. After GM rejects the Pending correction, a new Pending correction request MUST be allowed (proving partial filter)
        var rejectResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/corrections/{pendingCorrectionId}/review",
            new AttendanceDecisionRequest(false, "رد درخواست اول برای بررسی امکان ثبت درخواست جدید"));
        Assert.Equal(HttpStatusCode.OK, rejectResp.StatusCode);

        var nextCorrectionResp = await empClient1.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(checkIn.AttendanceRecordId, checkIn.ServerRecordedAtUtc.AddMinutes(-5), null, "درخواست اصلاح جدید پس از رد درخواست قبلی"));
        Assert.Equal(HttpStatusCode.Created, nextCorrectionResp.StatusCode);
    }

    [Fact]
    public async Task ConcurrentGeneralManagerDecisions_OnCorrection_Incomplete_And_Temporary_ShouldPreventContradictoryReviews()
    {
        var anonClient = _factory.CreateClient();

        using var bootReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/bootstrap/general-managers");
        bootReq.Headers.Add("X-Bootstrap-Secret", _factory.TestBootstrapSecret);
        bootReq.Content = JsonContent.Create(new BootstrapGeneralManagersRequest(
        [
            new BootstrapGeneralManagerInput("gm.race.p2a", "09123009011", "gmrace1@abresan.local", "StrongPass#2026!", "مدیر", "اول", null),
            new BootstrapGeneralManagerInput("gm.race.p2b", "09123009012", "gmrace2@abresan.local", "StrongPass#2026!", "مدیر", "دوم", null)
        ]));
        (await anonClient.SendAsync(bootReq)).EnsureSuccessStatusCode();

        var gm1 = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.race.p2a", "StrongPass#2026!", "dev-gmrace-1", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;
        var gm2 = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.race.p2b", "StrongPass#2026!", "dev-gmrace-2", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;

        var gm1Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm1.AccessToken), "192.168.50.21");
        var gm2Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm2.AccessToken), "172.20.2.21");

        var dept = await CreateDepartmentAsync(gm1Client, "GMRACE-D1", "واحد تست هم‌زمانی مدیران");
        var emp = await InviteRegisterAndLoginAsync(gm1Client, anonClient, "emp.gmrace", "09123009013", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gm1Client, anonClient, "sup.gmrace", "09123009014", SystemRoles.Supervisor, dept.Id);

        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.145");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.146");

        // --- Scenario A: Contradictory simultaneous GM decisions on a Correction Request ---
        var completedPunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-gmrace-in-1"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(5));
        await empClient.PostAsJsonAsync("/api/v1/attendance/check-out", new AttendancePunchRequest("idem-gmrace-out-1"));

        var corrCreateResp = await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(completedPunch.AttendanceRecordId, completedPunch.ServerRecordedAtUtc.AddMinutes(-10), null, "درخواست اصلاح برای آزمون رقابت مدیران"));
        Assert.Equal(HttpStatusCode.Created, corrCreateResp.StatusCode);
        var corr = (await corrCreateResp.Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;

        var corrRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{corr.Id}/review", new AttendanceDecisionRequest(true, "تأیید توسط مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{corr.Id}/review", new AttendanceDecisionRequest(false, "رد توسط مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], corrRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        // --- Scenario B: Contradictory simultaneous GM decisions on an Incomplete Record ---
        _factory.Clock.Advance(TimeSpan.FromHours(2));
        var incompletePunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("idem-gmrace-in-2"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        var incRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/{incompletePunch.AttendanceRecordId}/resolve-incomplete",
                new ResolveIncompleteAttendanceRequest(incompletePunch.ServerRecordedAtUtc.AddHours(8), "تعیین تکلیف با خروج توسط مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/{incompletePunch.AttendanceRecordId}/resolve-incomplete",
                new ResolveIncompleteAttendanceRequest(null, "تثبیت بدون خروج توسط مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], incRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        // Even after resolution (whether Corrected or confirmed Incomplete without checkout), a subsequent resolution attempt MUST return 409 Conflict
        var incReplay = await gm1Client.PostAsJsonAsync($"/api/v1/attendance/{incompletePunch.AttendanceRecordId}/resolve-incomplete",
            new ResolveIncompleteAttendanceRequest(incompletePunch.ServerRecordedAtUtc.AddHours(7), "تلاش دوم تعیین تکلیف"));
        Assert.Equal(HttpStatusCode.Conflict, incReplay.StatusCode);

        // --- Scenario C: Contradictory simultaneous GM decisions on a Temporary Attendance Record ---
        var tempCreateResp = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddHours(-4),
                _factory.Clock.UtcNow.AddHours(-1),
                "تردد موقت برای آزمون رقابت مدیران",
                "idem-gmrace-temp-1"));
        Assert.Equal(HttpStatusCode.Created, tempCreateResp.StatusCode);
        var tempRecord = (await tempCreateResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        var tempRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review", new AttendanceDecisionRequest(true, "تأیید تردد موقت توسط مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review", new AttendanceDecisionRequest(false, "رد تردد موقت توسط مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], tempRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        Assert.Equal(1, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == completedPunch.AttendanceRecordId && rv.ReviewType == AttendanceReviewType.CorrectionRequestDecision));
        Assert.Equal(1, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == incompletePunch.AttendanceRecordId && rv.ReviewType == AttendanceReviewType.IncompleteRecordResolution));
        Assert.Equal(1, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == tempRecord.Id && rv.ReviewType == AttendanceReviewType.TemporaryEntryApproval));
    }

    [Fact]
    public async Task ConcurrentTemporaryRegistration_WithSameIdempotencyKey_ShouldBeIdempotentWithout500()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.tmpidem", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.22");

        var dept = await CreateDepartmentAsync(gmClient, "TMPIDEM-D1", "واحد هم‌زمانی موقت");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.tmpidem", "09123009021", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.tmpidem", "09123009022", SystemRoles.Supervisor, dept.Id);

        var supClient1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.147");
        var supClient2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.148");

        var payload = new SupervisorTemporaryAttendanceRequest(
            emp.User.EmployeeId!.Value,
            _factory.Clock.UtcNow.AddHours(-3),
            _factory.Clock.UtcNow.AddHours(-1),
            "ثبت موقت هم‌زمان با کلید یکسان",
            "idem-tmp-race-same-key");

        var responses = await Task.WhenAll(
            supClient1.PostAsJsonAsync("/api/v1/attendance/temporary", payload),
            supClient2.PostAsJsonAsync("/api/v1/attendance/temporary", payload));

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        var d1 = (await responses[0].Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        var d2 = (await responses[1].Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        Assert.Equal(d1.Id, d2.Id);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
        Assert.Equal(1, await db.AttendanceRecords.AsNoTracking().CountAsync(r => r.EmployeeId == emp.User.EmployeeId));
    }

    [Fact]
    public async Task AtomicAudit_SuccessPaths_ShouldCommitOperationAndAuditAtomicallyAcrossAllSensitiveAttendanceFlows()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.audit.ok", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.30");

        var dept = await CreateDepartmentAsync(gmClient, "AUD-OK-D1", "واحد تایید اتمیک");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.ok", "09123010001", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.audit.ok", "09123010002", SystemRoles.Supervisor, dept.Id);

        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.151");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.152");

        // 1. Check-In & Check-Out
        var checkInResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("atomic-ok-in-0001", "atomic-ok-evt-in-1"));
        Assert.Equal(HttpStatusCode.Created, checkInResp.StatusCode);
        var checkIn = (await checkInResp.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        _factory.Clock.Advance(TimeSpan.FromHours(6));
        var checkOutResp = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("atomic-ok-out-0001", "atomic-ok-evt-out-1"));
        Assert.Equal(HttpStatusCode.OK, checkOutResp.StatusCode);

        // 2. Correction Request & Review
        var corrCreateResp = await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(checkIn.AttendanceRecordId, checkIn.ServerRecordedAtUtc.AddMinutes(-10), null, "اصلاح ساعت ورود با تایید اتمیک"));
        Assert.Equal(HttpStatusCode.Created, corrCreateResp.StatusCode);
        var corr = (await corrCreateResp.Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;

        var corrReviewResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/corrections/{corr.Id}/review",
            new AttendanceDecisionRequest(true, "تأیید اصلاح تردد در آزمون اتمیک"));
        Assert.Equal(HttpStatusCode.OK, corrReviewResp.StatusCode);

        // 3. Offline Sync
        _factory.Clock.Advance(TimeSpan.FromHours(4));
        var syncNow = _factory.Clock.UtcNow;
        var syncResp = await empClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("atomic-ok-off-in-1", "atomic-ok-off-idem-in-1", AttendanceEventType.CheckIn, syncNow.AddHours(-2)),
            new OfflineAttendanceEventItem("atomic-ok-off-out-1", "atomic-ok-off-idem-out-1", AttendanceEventType.CheckOut, syncNow.AddHours(-1))
        ]));
        Assert.Equal(HttpStatusCode.OK, syncResp.StatusCode);

        // 4. Temporary Attendance Register & Review
        var tempRegResp = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddDays(-2).AddHours(-4),
                _factory.Clock.UtcNow.AddDays(-2).AddHours(-1),
                "ثبت تردد موقت در آزمون اتمیک",
                "atomic-ok-temp-idem-1"));
        Assert.Equal(HttpStatusCode.Created, tempRegResp.StatusCode);
        var tempRecord = (await tempRegResp.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        var tempReviewResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review",
            new AttendanceDecisionRequest(true, "تأیید تردد موقت در آزمون اتمیک"));
        Assert.Equal(HttpStatusCode.OK, tempReviewResp.StatusCode);

        // 5. Incomplete Attendance Detect & Resolve
        _factory.Clock.Advance(TimeSpan.FromHours(2));
        var incPunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("atomic-ok-inc-in-1", "atomic-ok-inc-evt-1"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        var detectResp = await gmClient.PostAsync("/api/v1/attendance/incomplete/detect", null);
        Assert.Equal(HttpStatusCode.OK, detectResp.StatusCode);
        var detected = (await detectResp.Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        Assert.Contains(incPunch.AttendanceRecordId, detected.FlaggedRecordIds);

        var resolveResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/{incPunch.AttendanceRecordId}/resolve-incomplete",
            new ResolveIncompleteAttendanceRequest(incPunch.ServerRecordedAtUtc.AddHours(8), "تعیین تکلیف تردد ناقص در آزمون اتمیک"));
        Assert.Equal(HttpStatusCode.OK, resolveResp.StatusCode);

        // 6. Device Register & Revoke
        var devCreateResp = await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("ATOMIC-OK-DEV-01", "ترمینال آزمون اتمیک", AttendanceDeviceKind.FactoryKioskTerminal));
        Assert.Equal(HttpStatusCode.Created, devCreateResp.StatusCode);
        var device = (await devCreateResp.Content.ReadFromJsonAsync<AttendanceDeviceDto>())!;

        var devRevokeResp = await gmClient.PostAsJsonAsync($"/api/v1/attendance/devices/{device.Id}/revoke",
            new RevokeAttendanceDeviceRequest("ابطال دستگاه پس از اتمام دوره آزمون"));
        Assert.Equal(HttpStatusCode.OK, devRevokeResp.StatusCode);

        // Verify ALL 11 sensitive AuditLog entries committed atomically with exact RecordIds
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_IN" && a.RecordId == checkIn.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_OUT" && a.RecordId == checkIn.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_OFFLINE_SYNC_PROCESSED" && a.RecordId == emp.User.EmployeeId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CORRECTION_REQUESTED" && a.RecordId == corr.Id.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CORRECTION_APPROVED" && a.RecordId == checkIn.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_TEMPORARY_REGISTERED" && a.RecordId == tempRecord.Id.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_TEMPORARY_APPROVED" && a.RecordId == tempRecord.Id.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == incPunch.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_RESOLVED" && a.RecordId == incPunch.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REGISTERED" && a.RecordId == device.Id.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REVOKED" && a.RecordId == device.Id.ToString()));
    }

    [Fact]
    public async Task AtomicAudit_WhenAuditInsertFailsInPostgres_ShouldRollbackAllSensitiveAttendanceOperations()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.audit.rb", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.31");

        var dept = await CreateDepartmentAsync(gmClient, "AUD-RB-D1", "واحد آزمون بازگشت تراکنش");
        var emp1 = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.rb1", "09123010011", SystemRoles.Employee, dept.Id);
        var emp2 = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.rb2", "09123010012", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.audit.rb", "09123010013", SystemRoles.Supervisor, dept.Id);

        var emp1Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp1.AccessToken), "192.168.50.153");
        var emp2Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp2.AccessToken), "192.168.50.154");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.155");

        // Prepare baseline committed entities BEFORE enabling the audit failure trigger:
        // (a) An Open record for emp1 (to test Check-Out rollback, then later Incomplete Detect/Resolve rollback)
        var openPunch = (await (await emp1Client.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("rb-base-in-0001", "rb-base-evt-in-1"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        // (b) A Completed record + Pending Correction Request for emp2
        var emp2In = (await (await emp2Client.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("rb-base-e2-in-1", "rb-base-e2-evt-1"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(5));
        await emp2Client.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("rb-base-e2-out-1", "rb-base-e2-evt-2"));

        var pendingCorr = (await (await emp2Client.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(emp2In.AttendanceRecordId, emp2In.ServerRecordedAtUtc.AddMinutes(-15), null, "درخواست اصلاح پایه برای تست بازگشت"))).Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;

        // (c) A Pending Temporary Attendance record for emp2
        var pendingTemp = (await (await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp2.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddDays(-1).AddHours(-4),
                _factory.Clock.UtcNow.AddDays(-1).AddHours(-1),
                "تردد موقت پایه برای تست بازگشت",
                "rb-base-temp-0001"))).Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        // (d) An active AttendanceDevice for revoke rollback testing
        var existingDevice = (await (await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("RB-BASE-DEV-01", "دستگاه پایه آزمون بازگشت", AttendanceDeviceKind.FactoryKioskTerminal))).Content.ReadFromJsonAsync<AttendanceDeviceDto>())!;

        // Advance clock past the 60-second punch cooldown so emp2's Check-In and Offline Sync genuinely reach audit insertion
        _factory.Clock.Advance(TimeSpan.FromMinutes(10));

        // Install real PostgreSQL BEFORE INSERT trigger on audit_logs that unconditionally aborts every audit insert
        await InstallAuditInsertFailureTriggerAsync();
        try
        {
            // 1. Check-In failure -> emp2 MUST NOT get a new Open record or Event
            var failCheckIn = await emp2Client.PostAsJsonAsync("/api/v1/attendance/check-in",
                new AttendancePunchRequest("rb-fail-in-0001", "rb-fail-evt-in-1"));
            Assert.Equal(HttpStatusCode.InternalServerError, failCheckIn.StatusCode);

            // 2. Check-Out failure -> emp1's open record MUST stay Open with CheckOutUtc == null
            var failCheckOut = await emp1Client.PostAsJsonAsync("/api/v1/attendance/check-out",
                new AttendancePunchRequest("rb-fail-out-0001", "rb-fail-evt-out-1"));
            Assert.Equal(HttpStatusCode.InternalServerError, failCheckOut.StatusCode);

            // 3. Offline Sync failure -> zero new sync records / events for emp2
            var failSyncNow = _factory.Clock.UtcNow;
            var failSync = await emp2Client.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
            [
                new OfflineAttendanceEventItem("rb-fail-off-in-1", "rb-fail-off-idem-1", AttendanceEventType.CheckIn, failSyncNow.AddMinutes(-2))
            ]));
            Assert.Equal(HttpStatusCode.InternalServerError, failSync.StatusCode);

            // 4. Temporary Attendance Register failure -> zero new temporary records
            var failTempReg = await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
                new SupervisorTemporaryAttendanceRequest(
                    emp2.User.EmployeeId!.Value,
                    _factory.Clock.UtcNow.AddDays(-3).AddHours(-4),
                    _factory.Clock.UtcNow.AddDays(-3).AddHours(-1),
                    "ثبت موقت که باید بازگشت شود",
                    "rb-fail-temp-0001"));
            Assert.Equal(HttpStatusCode.InternalServerError, failTempReg.StatusCode);

            // 5. Temporary Attendance Review failure -> pendingTemp MUST remain PendingManagerApproval with 0 reviews
            var failTempReview = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{pendingTemp.Id}/review",
                new AttendanceDecisionRequest(true, "تأیید موقت که باید بازگشت شود"));
            Assert.Equal(HttpStatusCode.InternalServerError, failTempReview.StatusCode);

            // 6. Correction Request Create failure (on emp1's open record) -> zero correction requests for openPunch
            var failCorrCreate = await emp1Client.PostAsJsonAsync("/api/v1/attendance/corrections",
                new CreateAttendanceCorrectionRequest(openPunch.AttendanceRecordId, openPunch.ServerRecordedAtUtc.AddMinutes(-5), null, "درخواست اصلاح که باید بازگشت شود"));
            Assert.Equal(HttpStatusCode.InternalServerError, failCorrCreate.StatusCode);

            // 7. Correction Review failure -> pendingCorr MUST stay Pending, emp2In stays Completed with original CheckInUtc & 0 reviews
            var failCorrReview = await gmClient.PostAsJsonAsync($"/api/v1/attendance/corrections/{pendingCorr.Id}/review",
                new AttendanceDecisionRequest(true, "بررسی اصلاح که باید بازگشت شود"));
            Assert.Equal(HttpStatusCode.InternalServerError, failCorrReview.StatusCode);

            // 8. Incomplete Detection failure -> advance clock so emp1's openPunch is overdue (>16h); detect MUST roll back
            _factory.Clock.Advance(TimeSpan.FromHours(20));
            var failDetect = await gmClient.PostAsync("/api/v1/attendance/incomplete/detect", null);
            Assert.Equal(HttpStatusCode.InternalServerError, failDetect.StatusCode);

            // 9. Incomplete Resolution failure -> openPunch is overdue, resolve MUST roll back (remains Open, IsIncompleteFlagged=false, CheckOutUtc=null, 0 reviews)
            var failResolve = await gmClient.PostAsJsonAsync($"/api/v1/attendance/{openPunch.AttendanceRecordId}/resolve-incomplete",
                new ResolveIncompleteAttendanceRequest(openPunch.ServerRecordedAtUtc.AddHours(8), "تعیین تکلیف که باید بازگشت شود"));
            Assert.Equal(HttpStatusCode.InternalServerError, failResolve.StatusCode);

            // 10. Device Register failure -> device code RB-FAIL-DEV-01 MUST NOT exist
            var failDevReg = await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
                new RegisterAttendanceDeviceRequest("RB-FAIL-DEV-01", "دستگاه ناموفق", AttendanceDeviceKind.FactoryKioskTerminal));
            Assert.Equal(HttpStatusCode.InternalServerError, failDevReg.StatusCode);

            // 11. Device Revoke failure -> existingDevice MUST remain IsRevoked=false, IsAuthorized=true
            var failDevRevoke = await gmClient.PostAsJsonAsync($"/api/v1/attendance/devices/{existingDevice.Id}/revoke",
                new RevokeAttendanceDeviceRequest("ابطال که باید بازگشت شود"));
            Assert.Equal(HttpStatusCode.InternalServerError, failDevRevoke.StatusCode);

            // Assert COMPLETE rollback across every single table in PostgreSQL
            using var verifyScope = _factory.Services.CreateScope();
            var db = verifyScope.ServiceProvider.GetRequiredService<AbresanDbContext>();

            var emp1Rec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == openPunch.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Open, emp1Rec.Status);
            Assert.Null(emp1Rec.CheckOutUtc);
            Assert.False(emp1Rec.IsIncompleteFlagged);
            Assert.Equal(1, await db.AttendanceEvents.AsNoTracking().CountAsync(e => e.EmployeeId == emp1.User.EmployeeId));
            Assert.Equal(0, await db.AttendanceCorrectionRequests.AsNoTracking().CountAsync(c => c.AttendanceRecordId == openPunch.AttendanceRecordId));
            Assert.Equal(0, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == openPunch.AttendanceRecordId));
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == openPunch.AttendanceRecordId.ToString()));
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_RESOLVED" && a.RecordId == openPunch.AttendanceRecordId.ToString()));

            // emp2 still has ONLY the 2 baseline records (emp2In + pendingTemp), 0 sync records, 0 reviews
            Assert.Equal(2, await db.AttendanceRecords.AsNoTracking().CountAsync(r => r.EmployeeId == emp2.User.EmployeeId));
            Assert.Equal(0, await db.AttendanceSyncRecords.AsNoTracking().CountAsync(s => s.EmployeeId == emp2.User.EmployeeId));
            Assert.Equal(0, await db.AttendanceReviews.AsNoTracking().CountAsync(rv => rv.AttendanceRecordId == emp2In.AttendanceRecordId || rv.AttendanceRecordId == pendingTemp.Id));

            var reloadedCorr = await db.AttendanceCorrectionRequests.AsNoTracking().SingleAsync(c => c.Id == pendingCorr.Id);
            Assert.Equal(AttendanceCorrectionStatus.Pending, reloadedCorr.Status);
            var reloadedEmp2In = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == emp2In.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Completed, reloadedEmp2In.Status);
            Assert.Equal(emp2In.ServerRecordedAtUtc, reloadedEmp2In.CheckInUtc);

            var reloadedTemp = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == pendingTemp.Id);
            Assert.Equal(AttendanceRecordStatus.PendingManagerApproval, reloadedTemp.Status);
            Assert.True(reloadedTemp.RequiresManagerApproval);

            Assert.False(await db.AttendanceDevices.AsNoTracking().AnyAsync(d => d.DeviceCode == "RB-FAIL-DEV-01"));
            var reloadedDev = await db.AttendanceDevices.AsNoTracking().SingleAsync(d => d.Id == existingDevice.Id);
            Assert.False(reloadedDev.IsRevoked);
            Assert.True(reloadedDev.IsAuthorized);
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REVOKED" && a.RecordId == existingDevice.Id.ToString()));
        }
        finally
        {
            await RemoveAuditInsertFailureTriggerAsync();
        }

        // After removing the trigger, previously rolled-back operations succeed cleanly with no leaked state
        var recoverDevResp = await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("RB-FAIL-DEV-01", "دستگاه بازیابی‌شده", AttendanceDeviceKind.FactoryKioskTerminal));
        Assert.Equal(HttpStatusCode.Created, recoverDevResp.StatusCode);
    }

    [Fact]
    public async Task AtomicAudit_WhenMainOperationFails_ShouldLeaveZeroSuccessAuditLogs()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.audit.fail", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.32");

        var dept = await CreateDepartmentAsync(gmClient, "AUD-FAIL-D1", "واحد خطای عملیات اصلی");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.fail", "09123010021", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.audit.fail", "09123010022", SystemRoles.Supervisor, dept.Id);

        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.156");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.157");

        // 1. Check-Out without an open record -> 409 Conflict -> 0 ATTENDANCE_CHECK_OUT audit logs
        var noOpenOut = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("failmain-noopen-out-1"));
        Assert.Equal(HttpStatusCode.Conflict, noOpenOut.StatusCode);

        // 2. Valid Check-In (1 audit), then duplicate Check-In (409) & cooldown Check-Out (409) -> STILL only 1 Check-In audit & 0 Check-Out audits
        var openPunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("failmain-in-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;

        var dupIn = await empClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("failmain-in-0002"));
        Assert.Equal(HttpStatusCode.Conflict, dupIn.StatusCode);

        var cooldownOut = await empClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("failmain-cool-out-1"));
        Assert.Equal(HttpStatusCode.Conflict, cooldownOut.StatusCode);

        // 3. Duplicate Pending Correction -> 409 Conflict -> STILL only 1 ATTENDANCE_CORRECTION_REQUESTED audit
        var corr1Resp = await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(openPunch.AttendanceRecordId, openPunch.ServerRecordedAtUtc.AddMinutes(-10), null, "درخواست اصلاح اول"));
        Assert.Equal(HttpStatusCode.Created, corr1Resp.StatusCode);

        var corr2Resp = await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(openPunch.AttendanceRecordId, openPunch.ServerRecordedAtUtc.AddMinutes(-5), null, "درخواست اصلاح تکراری"));
        Assert.Equal(HttpStatusCode.Conflict, corr2Resp.StatusCode);

        // 4. Temporary attendance without CheckOutUtc approved while Open record exists -> 409 Conflict -> 0 ATTENDANCE_TEMPORARY_APPROVED audits
        var tempNoOut = (await (await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(emp.User.EmployeeId!.Value, _factory.Clock.UtcNow.AddMinutes(-20), null, "موقت بدون خروج هنگام وجود رکورد باز", "failmain-temp-1"))).Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;
        var tempApproveFail = await gmClient.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempNoOut.Id}/review",
            new AttendanceDecisionRequest(true, "تلاش تایید متعارض"));
        Assert.Equal(HttpStatusCode.Conflict, tempApproveFail.StatusCode);

        // 5. Duplicate Device Code (409) & Double Device Revoke (409) -> exactly 1 REGISTERED and 1 REVOKED audit
        var dev = (await (await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("FAILMAIN-DEV-01", "دستگاه اصلی", AttendanceDeviceKind.FactoryKioskTerminal))).Content.ReadFromJsonAsync<AttendanceDeviceDto>())!;
        var dupDevResp = await gmClient.PostAsJsonAsync("/api/v1/attendance/devices",
            new RegisterAttendanceDeviceRequest("FAILMAIN-DEV-01", "دستگاه تکراری", AttendanceDeviceKind.FactoryKioskTerminal));
        Assert.Equal(HttpStatusCode.Conflict, dupDevResp.StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await gmClient.PostAsJsonAsync($"/api/v1/attendance/devices/{dev.Id}/revoke",
            new RevokeAttendanceDeviceRequest("ابطال معتبر اول"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await gmClient.PostAsJsonAsync($"/api/v1/attendance/devices/{dev.Id}/revoke",
            new RevokeAttendanceDeviceRequest("ابطال تکراری نامعتبر"))).StatusCode);

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_IN"));
        Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_OUT"));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CORRECTION_REQUESTED"));
        Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_TEMPORARY_APPROVED"));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REGISTERED"));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REVOKED"));
    }

    [Fact]
    public async Task AtomicAudit_MultiStepOperations_ShouldRollbackAllStepsAtomicallyWhenAuditFails()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.audit.multi", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.33");

        var dept = await CreateDepartmentAsync(gmClient, "AUD-MUL-D1", "واحد عملیات چندمرحله‌ای");
        var empPunch = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.mul1", "09123010031", SystemRoles.Employee, dept.Id);
        var empSync = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.mul2", "09123010032", SystemRoles.Employee, dept.Id);

        var empPunchClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empPunch.AccessToken), "192.168.50.158");
        var empSyncClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), empSync.AccessToken), "192.168.50.159");

        // --- Multi-Step Scenario A: Overdue Check-In ---
        // Step 1 flags stale Open record as Incomplete (+ ATTENDANCE_INCOMPLETE_FLAGGED) and calls SaveChangesAsync;
        // Step 2 inserts new Open record (+ ATTENDANCE_CHECK_IN) and calls SaveChangesAsync.
        // Failing ONLY on ATTENDANCE_CHECK_IN MUST roll back BOTH Step 2 AND Step 1!
        var stalePunch = (await (await empPunchClient.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("multi-stale-in-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        await InstallAuditInsertFailureTriggerAsync("ATTENDANCE_CHECK_IN");
        try
        {
            var failMultiCheckIn = await empPunchClient.PostAsJsonAsync("/api/v1/attendance/check-in",
                new AttendancePunchRequest("multi-next-in-0002"));
            Assert.Equal(HttpStatusCode.InternalServerError, failMultiCheckIn.StatusCode);
        }
        finally
        {
            await RemoveAuditInsertFailureTriggerAsync();
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var staleRec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == stalePunch.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Open, staleRec.Status);
            Assert.False(staleRec.IsIncompleteFlagged);
            Assert.Equal(1, await db.AttendanceRecords.AsNoTracking().CountAsync(r => r.EmployeeId == empPunch.User.EmployeeId));
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == stalePunch.AttendanceRecordId.ToString()));
            Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_IN"));
        }

        // --- Multi-Step Scenario B: Overdue Check-Out ---
        // Failing on ATTENDANCE_INCOMPLETE_FLAGGED MUST roll back the Incomplete flag (status remains Open);
        // After trigger removal, Check-Out on the overdue record commits Incomplete + ATTENDANCE_INCOMPLETE_FLAGGED atomically and returns 409 Conflict.
        await InstallAuditInsertFailureTriggerAsync("ATTENDANCE_INCOMPLETE_FLAGGED");
        try
        {
            var failOverdueOut = await empPunchClient.PostAsJsonAsync("/api/v1/attendance/check-out",
                new AttendancePunchRequest("multi-overdue-out-1"));
            Assert.Equal(HttpStatusCode.InternalServerError, failOverdueOut.StatusCode);
        }
        finally
        {
            await RemoveAuditInsertFailureTriggerAsync();
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var staleRec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == stalePunch.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Open, staleRec.Status);
            Assert.False(staleRec.IsIncompleteFlagged);
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == stalePunch.AttendanceRecordId.ToString()));
        }

        var committedOverdueOut = await empPunchClient.PostAsJsonAsync("/api/v1/attendance/check-out",
            new AttendancePunchRequest("multi-overdue-out-2"));
        Assert.Equal(HttpStatusCode.Conflict, committedOverdueOut.StatusCode);

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            var flaggedRec = await db.AttendanceRecords.AsNoTracking().SingleAsync(r => r.Id == stalePunch.AttendanceRecordId);
            Assert.Equal(AttendanceRecordStatus.Incomplete, flaggedRec.Status);
            Assert.True(flaggedRec.IsIncompleteFlagged);
            Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == stalePunch.AttendanceRecordId.ToString()));
        }

        // --- Multi-Step Scenario C: Multi-item Offline Sync batch ---
        // Both CheckIn and CheckOut items call SaveChangesAsync inside the batch transaction;
        // failing on final ATTENDANCE_OFFLINE_SYNC_PROCESSED MUST roll back ALL records, events, and sync rows!
        var syncNow = _factory.Clock.UtcNow;
        await InstallAuditInsertFailureTriggerAsync("ATTENDANCE_OFFLINE_SYNC_PROCESSED");
        try
        {
            var failBatchResp = await empSyncClient.PostAsJsonAsync("/api/v1/attendance/offline-sync", new OfflineAttendanceSyncRequest(
            [
                new OfflineAttendanceEventItem("multi-off-in-0001", "multi-off-idem-in-1", AttendanceEventType.CheckIn, syncNow.AddHours(-3)),
                new OfflineAttendanceEventItem("multi-off-out-0001", "multi-off-idem-out-1", AttendanceEventType.CheckOut, syncNow.AddHours(-1))
            ]));
            Assert.Equal(HttpStatusCode.InternalServerError, failBatchResp.StatusCode);
        }
        finally
        {
            await RemoveAuditInsertFailureTriggerAsync();
        }

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();
            Assert.Equal(0, await db.AttendanceRecords.AsNoTracking().CountAsync(r => r.EmployeeId == empSync.User.EmployeeId));
            Assert.Equal(0, await db.AttendanceEvents.AsNoTracking().CountAsync(e => e.EmployeeId == empSync.User.EmployeeId));
            Assert.Equal(0, await db.AttendanceSyncRecords.AsNoTracking().CountAsync(s => s.EmployeeId == empSync.User.EmployeeId));
            Assert.Equal(0, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_OFFLINE_SYNC_PROCESSED"));
        }
    }

    [Fact]
    public async Task AtomicAudit_RetriesAndIdempotency_ShouldNeverProduceDuplicateAuditLogs()
    {
        var anonClient = _factory.CreateClient();
        var gm = await _factory.BootstrapSingleManagerAndLoginAsync(anonClient, "gm.audit.retry", "StrongPass#2026!");
        var gmClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm.AccessToken), "192.168.50.34");

        var dept = await CreateDepartmentAsync(gmClient, "AUD-RET-D1", "واحد تکرار بدون لاگ تکراری");
        var emp = await InviteRegisterAndLoginAsync(gmClient, anonClient, "emp.audit.retry", "09123010041", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gmClient, anonClient, "sup.audit.retry", "09123010042", SystemRoles.Supervisor, dept.Id);

        var empClient1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.161");
        var empClient2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.162");
        var supClient1 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.163");
        var supClient2 = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.164");

        // 1. Concurrent & sequential Check-In replay with identical IdempotencyKey -> exactly 1 ATTENDANCE_CHECK_IN
        var checkInPayload = new AttendancePunchRequest("retry-checkin-idem-01", "retry-checkin-evt-01");
        var checkInRace = await Task.WhenAll(
            empClient1.PostAsJsonAsync("/api/v1/attendance/check-in", checkInPayload),
            empClient2.PostAsJsonAsync("/api/v1/attendance/check-in", checkInPayload));
        Assert.Single(checkInRace, r => r.StatusCode == HttpStatusCode.Created);
        Assert.Single(checkInRace, r => r.StatusCode == HttpStatusCode.OK);

        var checkInSeqReplay = await empClient1.PostAsJsonAsync("/api/v1/attendance/check-in", checkInPayload);
        Assert.Equal(HttpStatusCode.OK, checkInSeqReplay.StatusCode);
        var checkInBody = (await checkInSeqReplay.Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        Assert.True(checkInBody.IsDuplicateReplay);

        // 2. Sequential Check-Out replay with identical IdempotencyKey -> exactly 1 ATTENDANCE_CHECK_OUT
        _factory.Clock.Advance(TimeSpan.FromHours(6));
        var checkOutPayload = new AttendancePunchRequest("retry-checkout-idem-01", "retry-checkout-evt-01");
        Assert.Equal(HttpStatusCode.OK, (await empClient1.PostAsJsonAsync("/api/v1/attendance/check-out", checkOutPayload)).StatusCode);
        var checkOutReplay = await empClient1.PostAsJsonAsync("/api/v1/attendance/check-out", checkOutPayload);
        Assert.Equal(HttpStatusCode.OK, checkOutReplay.StatusCode);
        Assert.True((await checkOutReplay.Content.ReadFromJsonAsync<AttendancePunchResponse>())!.IsDuplicateReplay);

        // 3. Offline Sync batch replayed twice -> exactly 1 ATTENDANCE_OFFLINE_SYNC_PROCESSED
        _factory.Clock.Advance(TimeSpan.FromHours(3));
        var syncNow = _factory.Clock.UtcNow;
        var syncPayload = new OfflineAttendanceSyncRequest(
        [
            new OfflineAttendanceEventItem("retry-off-in-0001", "retry-off-idem-in-1", AttendanceEventType.CheckIn, syncNow.AddHours(-2)),
            new OfflineAttendanceEventItem("retry-off-out-0001", "retry-off-idem-out-1", AttendanceEventType.CheckOut, syncNow.AddHours(-1))
        ]);
        Assert.Equal(HttpStatusCode.OK, (await empClient1.PostAsJsonAsync("/api/v1/attendance/offline-sync", syncPayload)).StatusCode);
        var syncReplayResp = await empClient1.PostAsJsonAsync("/api/v1/attendance/offline-sync", syncPayload);
        Assert.Equal(HttpStatusCode.OK, syncReplayResp.StatusCode);
        var syncReplay = (await syncReplayResp.Content.ReadFromJsonAsync<OfflineAttendanceSyncResponse>())!;
        Assert.Equal(0, syncReplay.SyncedCount);
        Assert.Equal(2, syncReplay.DuplicateIgnoredCount);

        // 4. Concurrent & sequential Temporary Registration with same IdempotencyKey -> exactly 1 ATTENDANCE_TEMPORARY_REGISTERED
        var tempPayload = new SupervisorTemporaryAttendanceRequest(
            emp.User.EmployeeId!.Value,
            _factory.Clock.UtcNow.AddDays(-2).AddHours(-4),
            _factory.Clock.UtcNow.AddDays(-2).AddHours(-1),
            "ثبت موقت با کلید تکرارشونده",
            "retry-temp-idem-0001");
        var tempRace = await Task.WhenAll(
            supClient1.PostAsJsonAsync("/api/v1/attendance/temporary", tempPayload),
            supClient2.PostAsJsonAsync("/api/v1/attendance/temporary", tempPayload));
        Assert.All(tempRace, r => Assert.Equal(HttpStatusCode.Created, r.StatusCode));
        var tempSeqReplay = await supClient1.PostAsJsonAsync("/api/v1/attendance/temporary", tempPayload);
        Assert.Equal(HttpStatusCode.Created, tempSeqReplay.StatusCode);
        var tempRecord = (await tempSeqReplay.Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        // 5. Repeated POST /incomplete/detect -> exactly 1 ATTENDANCE_INCOMPLETE_FLAGGED
        _factory.Clock.Advance(TimeSpan.FromHours(2));
        var incPunch = (await (await empClient1.PostAsJsonAsync("/api/v1/attendance/check-in",
            new AttendancePunchRequest("retry-inc-in-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        var detect1 = (await (await gmClient.PostAsync("/api/v1/attendance/incomplete/detect", null)).Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        var detect2 = (await (await gmClient.PostAsync("/api/v1/attendance/incomplete/detect", null)).Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        Assert.Equal(1, detect1.FlaggedCount);
        Assert.Equal(0, detect2.FlaggedCount);

        // 6. Device registration with Idempotency-Key HTTP header replayed -> exactly 1 ATTENDANCE_DEVICE_REGISTERED
        var devPayload = new RegisterAttendanceDeviceRequest("RETRY-DEV-01", "دستگاه آزمون تکرار", AttendanceDeviceKind.FactoryKioskTerminal);
        using var devReq1 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/attendance/devices") { Content = JsonContent.Create(devPayload) };
        devReq1.Headers.Add("Idempotency-Key", "retry-dev-http-idem-001");
        var devResp1 = await gmClient.SendAsync(devReq1);
        Assert.Equal(HttpStatusCode.Created, devResp1.StatusCode);
        var dev1 = (await devResp1.Content.ReadFromJsonAsync<AttendanceDeviceDto>())!;

        using var devReq2 = new HttpRequestMessage(HttpMethod.Post, "/api/v1/attendance/devices") { Content = JsonContent.Create(devPayload) };
        devReq2.Headers.Add("Idempotency-Key", "retry-dev-http-idem-001");
        var devResp2 = await gmClient.SendAsync(devReq2);
        Assert.Equal(HttpStatusCode.Created, devResp2.StatusCode);
        Assert.True(devResp2.Headers.TryGetValues("X-Idempotent-Replayed", out var replayHeader) && replayHeader.Contains("true"));

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_IN" && a.RecordId == checkInBody.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_CHECK_OUT" && a.RecordId == checkInBody.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_OFFLINE_SYNC_PROCESSED" && a.RecordId == emp.User.EmployeeId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_TEMPORARY_REGISTERED" && a.RecordId == tempRecord.Id.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" && a.RecordId == incPunch.AttendanceRecordId.ToString()));
        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a => a.ActionType == "ATTENDANCE_DEVICE_REGISTERED" && a.RecordId == dev1.Id.ToString()));
    }

    [Fact]
    public async Task AtomicAudit_ConcurrentGeneralManagers_ShouldCommitSingleDecisionAndSingleAuditLog()
    {
        var anonClient = _factory.CreateClient();

        using var bootReq = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/bootstrap/general-managers");
        bootReq.Headers.Add("X-Bootstrap-Secret", _factory.TestBootstrapSecret);
        bootReq.Content = JsonContent.Create(new BootstrapGeneralManagersRequest(
        [
            new BootstrapGeneralManagerInput("gm.audrace.a", "09123010051", "gmaud1@abresan.local", "StrongPass#2026!", "مدیر", "یک", null),
            new BootstrapGeneralManagerInput("gm.audrace.b", "09123010052", "gmaud2@abresan.local", "StrongPass#2026!", "مدیر", "دو", null)
        ]));
        (await anonClient.SendAsync(bootReq)).EnsureSuccessStatusCode();

        var gm1 = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.audrace.a", "StrongPass#2026!", "dev-gmaud-1", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;
        var gm2 = (await (await anonClient.PostAsJsonAsync("/api/v1/auth/login", new LoginRequest("gm.audrace.b", "StrongPass#2026!", "dev-gmaud-2", "Test"))).Content.ReadFromJsonAsync<LoginResponse>())!;

        var gm1Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm1.AccessToken), "192.168.50.35");
        var gm2Client = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), gm2.AccessToken), "172.20.2.35");

        var dept = await CreateDepartmentAsync(gm1Client, "AUD-GM-D1", "واحد رقابت اتمیک مدیران");
        var emp = await InviteRegisterAndLoginAsync(gm1Client, anonClient, "emp.audrace", "09123010053", SystemRoles.Employee, dept.Id);
        var sup = await InviteRegisterAndLoginAsync(gm1Client, anonClient, "sup.audrace", "09123010054", SystemRoles.Supervisor, dept.Id);

        var empClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), emp.AccessToken), "192.168.50.165");
        var supClient = AbresanTestFactory.WithRemoteIp(AbresanTestFactory.WithBearer(_factory.CreateClient(), sup.AccessToken), "192.168.50.166");

        // 1. Concurrent GM Correction Review -> 1 OK + 1 Conflict, and EXACTLY 1 decision AuditLog
        var completedPunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("audrace-in-0001"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(5));
        await empClient.PostAsJsonAsync("/api/v1/attendance/check-out", new AttendancePunchRequest("audrace-out-0001"));

        var corr = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/corrections",
            new CreateAttendanceCorrectionRequest(completedPunch.AttendanceRecordId, completedPunch.ServerRecordedAtUtc.AddMinutes(-10), null, "درخواست اصلاح رقابت اتمیک"))).Content.ReadFromJsonAsync<AttendanceCorrectionRequestDto>())!;

        var corrRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{corr.Id}/review", new AttendanceDecisionRequest(true, "تایید مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/corrections/{corr.Id}/review", new AttendanceDecisionRequest(false, "رد مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], corrRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        // 2. Concurrent GM Incomplete Detection + Concurrent GM Incomplete Resolution -> EXACTLY 1 FLAGGED & 1 RESOLVED AuditLog
        _factory.Clock.Advance(TimeSpan.FromHours(2));
        var incPunch = (await (await empClient.PostAsJsonAsync("/api/v1/attendance/check-in", new AttendancePunchRequest("audrace-in-0002"))).Content.ReadFromJsonAsync<AttendancePunchResponse>())!;
        _factory.Clock.Advance(TimeSpan.FromHours(20));

        var detectRace = await Task.WhenAll(
            gm1Client.PostAsync("/api/v1/attendance/incomplete/detect", null),
            gm2Client.PostAsync("/api/v1/attendance/incomplete/detect", null));
        Assert.All(detectRace, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        var d1 = (await detectRace[0].Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        var d2 = (await detectRace[1].Content.ReadFromJsonAsync<IncompleteAttendanceDetectionResponse>())!;
        Assert.Equal(1, d1.FlaggedCount + d2.FlaggedCount);

        var resolveRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/{incPunch.AttendanceRecordId}/resolve-incomplete",
                new ResolveIncompleteAttendanceRequest(incPunch.ServerRecordedAtUtc.AddHours(8), "تعیین تکلیف مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/{incPunch.AttendanceRecordId}/resolve-incomplete",
                new ResolveIncompleteAttendanceRequest(null, "تثبیت ناقص مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], resolveRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        // 3. Concurrent GM Temporary Attendance Review -> 1 OK + 1 Conflict, and EXACTLY 1 decision AuditLog
        var tempRecord = (await (await supClient.PostAsJsonAsync("/api/v1/attendance/temporary",
            new SupervisorTemporaryAttendanceRequest(
                emp.User.EmployeeId!.Value,
                _factory.Clock.UtcNow.AddDays(-2).AddHours(-4),
                _factory.Clock.UtcNow.AddDays(-2).AddHours(-1),
                "تردد موقت رقابت اتمیک",
                "audrace-temp-0001"))).Content.ReadFromJsonAsync<AttendanceRecordDetailDto>())!;

        var tempRace = await Task.WhenAll(
            gm1Client.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review", new AttendanceDecisionRequest(true, "تایید موقت مدیر اول")),
            gm2Client.PostAsJsonAsync($"/api/v1/attendance/temporary/{tempRecord.Id}/review", new AttendanceDecisionRequest(false, "رد موقت مدیر دوم")));
        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.Conflict], tempRace.Select(r => r.StatusCode).OrderBy(s => (int)s).ToArray());

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a =>
            (a.ActionType == "ATTENDANCE_CORRECTION_APPROVED" || a.ActionType == "ATTENDANCE_CORRECTION_REJECTED") &&
            a.RecordId == completedPunch.AttendanceRecordId.ToString()));

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a =>
            a.ActionType == "ATTENDANCE_INCOMPLETE_FLAGGED" &&
            a.RecordId == incPunch.AttendanceRecordId.ToString()));

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a =>
            a.ActionType == "ATTENDANCE_INCOMPLETE_RESOLVED" &&
            a.RecordId == incPunch.AttendanceRecordId.ToString()));

        Assert.Equal(1, await db.AuditLogs.AsNoTracking().CountAsync(a =>
            (a.ActionType == "ATTENDANCE_TEMPORARY_APPROVED" || a.ActionType == "ATTENDANCE_TEMPORARY_REJECTED") &&
            a.RecordId == tempRecord.Id.ToString()));
    }

    private async Task InstallAuditInsertFailureTriggerAsync(string? onlyForActionType = null)
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        var conditionSql = string.IsNullOrEmpty(onlyForActionType)
            ? "TRUE"
            : $"NEW.\"ActionType\" = '{onlyForActionType.Replace("'", "''", StringComparison.Ordinal)}'";

        var sql = $"""
            CREATE OR REPLACE FUNCTION fn_test_fail_audit_insert()
            RETURNS trigger AS $audit_fail$
            BEGIN
                IF {conditionSql} THEN
                    RAISE EXCEPTION 'Simulated audit_logs insert failure for %', NEW."ActionType"
                        USING ERRCODE = 'P0001';
                END IF;
                RETURN NEW;
            END;
            $audit_fail$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS trg_test_fail_audit_insert ON audit_logs;
            CREATE TRIGGER trg_test_fail_audit_insert
                BEFORE INSERT ON audit_logs
                FOR EACH ROW
                EXECUTE FUNCTION fn_test_fail_audit_insert();
            """;

        await db.Database.ExecuteSqlRawAsync(sql);
    }

    private async Task RemoveAuditInsertFailureTriggerAsync()
    {
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<AbresanDbContext>();

        const string sql = """
            DROP TRIGGER IF EXISTS trg_test_fail_audit_insert ON audit_logs;
            DROP FUNCTION IF EXISTS fn_test_fail_audit_insert();
            """;

        await db.Database.ExecuteSqlRawAsync(sql);
    }

    private static async Task<DepartmentDto> CreateDepartmentAsync(HttpClient gmClient, string code, string name)
    {
        var resp = await gmClient.PostAsJsonAsync("/api/v1/organization/departments", new CreateDepartmentRequest(code, name, null, null));
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<DepartmentDto>())!;
    }

    private static async Task<WorkGroupDto> CreateWorkGroupAsync(
        HttpClient gmClient,
        string code,
        string name,
        Guid departmentId,
        Guid? supervisorEmployeeId)
    {
        var resp = await gmClient.PostAsJsonAsync("/api/v1/organization/work-groups",
            new CreateWorkGroupRequest(code, name, departmentId, supervisorEmployeeId));
        resp.EnsureSuccessStatusCode();
        return (await resp.Content.ReadFromJsonAsync<WorkGroupDto>())!;
    }

    private static async Task<LoginResponse> InviteRegisterAndLoginAsync(
        HttpClient gmClient,
        HttpClient anonClient,
        string username,
        string mobile,
        string roleCode,
        Guid? departmentId,
        Guid? workGroupId = null)
    {
        var invResp = await gmClient.PostAsJsonAsync("/api/v1/organization/invitations",
            new CreateInvitationRequest(mobile, null, roleCode, departmentId, workGroupId, null, 24));
        invResp.EnsureSuccessStatusCode();
        var inv = (await invResp.Content.ReadFromJsonAsync<CreatedInvitationResponse>())!;

        var regResp = await anonClient.PostAsJsonAsync("/api/v1/auth/register",
            new RegisterByInvitationRequest(inv.InvitationCodePlaintext, username, mobile, "StrongPass#2026!", username, "آبرسان", null, null, null));
        regResp.EnsureSuccessStatusCode();

        var loginResp = await anonClient.PostAsJsonAsync("/api/v1/auth/login",
            new LoginRequest(username, "StrongPass#2026!", $"dev-{username}", "Android Test"));
        loginResp.EnsureSuccessStatusCode();
        return (await loginResp.Content.ReadFromJsonAsync<LoginResponse>())!;
    }
}
