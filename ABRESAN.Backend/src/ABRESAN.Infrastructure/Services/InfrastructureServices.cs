using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ABRESAN.Application.Common.Interfaces;
using ABRESAN.Domain.Contracts;
using ABRESAN.Domain.Entities;
using ABRESAN.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace ABRESAN.Infrastructure.Services;

public sealed class SystemDateTimeProvider : IDateTimeProvider
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public sealed class AuditLogService : IAuditLogService
{
    private static readonly HashSet<string> SensitiveKeyFragments = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "passwd", "pwd",
        "otp", "onetimecode", "verificationcode", "smscode",
        "secret", "token", "jwt", "bearer",
        "hash", "salt", "securitystamp",
        "authorization", "apikey", "api_key", "signingkey", "privatekey", "clientsecret",
        "cookie", "credential", "connectionstring"
    };

    private static readonly Regex BearerTokenPattern = new(
        @"\bBearer\s+[A-Za-z0-9\-._~+/]+=*",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex RawJwtPattern = new(
        @"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        RegexOptions.Compiled);

    private static readonly Regex InlineSecretPattern = new(
        @"\b(password|passwd|pwd|otp|otp_code|otpcode|token|access_token|refresh_token|secret|apikey|api_key|authorization)\s*([:=])\s*([^\s,;\]\}\)]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    private readonly AbresanDbContext _db;
    private readonly IDateTimeProvider _clock;
    private readonly ICurrentUserService _currentUser;

    public AuditLogService(AbresanDbContext db, IDateTimeProvider clock, ICurrentUserService currentUser)
    {
        _db = db;
        _clock = clock;
        _currentUser = currentUser;
    }

    public async Task WriteAsync(AuditEntryInput entry, CancellationToken cancellationToken = default)
    {
        _db.AuditLogs.Add(BuildAuditLog(entry));
        await _db.SaveChangesAsync(cancellationToken);
    }

    public void StageInCurrentTransaction(AuditEntryInput entry)
    {
        if (_db.Database.CurrentTransaction is null)
        {
            throw new InvalidOperationException(
                "StageInCurrentTransaction must be invoked inside an active database transaction.");
        }

        _db.AuditLogs.Add(BuildAuditLog(entry));
    }

    private AuditLog BuildAuditLog(AuditEntryInput entry)
    {
        return new AuditLog
        {
            ActorUserId = entry.OverrideActorUserId ?? _currentUser.UserId,
            ActorUsername = entry.OverrideActorUsername ?? _currentUser.Username,
            ActorRolesSnapshot = _currentUser.Roles.Count > 0 ? string.Join(",", _currentUser.Roles) : null,
            ActionType = entry.ActionType,
            EntityName = entry.EntityName,
            RecordId = entry.RecordId,
            OldValuesJson = SerializeRedacted(entry.OldValues),
            NewValuesJson = SerializeRedacted(entry.NewValues),
            Reason = RedactInlineSecrets(entry.Reason),
            OccurredAtUtc = _clock.UtcNow,
            RequestId = string.IsNullOrWhiteSpace(_currentUser.RequestId) ? Guid.NewGuid().ToString("N") : _currentUser.RequestId,
            CorrelationId = _currentUser.CorrelationId,
            ClientIpAddress = _currentUser.ClientIpAddress,
            UserAgent = _currentUser.UserAgent,
            HttpMethod = _currentUser.HttpMethod,
            RequestPath = _currentUser.RequestPath,
            StatusCode = entry.StatusCode,
            IsSecurityEvent = entry.IsSecurityEvent
        };
    }

    private static string? SerializeRedacted(object? value)
    {
        if (value is null)
        {
            return null;
        }

        var node = JsonSerializer.SerializeToNode(value, SerializerOptions);
        if (node is null)
        {
            return null;
        }

        RedactNode(node);
        return node.ToJsonString(SerializerOptions);
    }

    private static void RedactNode(JsonNode node)
    {
        if (node is JsonObject obj)
        {
            var keys = obj.Select(kvp => kvp.Key).ToList();
            foreach (var key in keys)
            {
                if (SensitiveKeyFragments.Any(frag => key.Contains(frag, StringComparison.OrdinalIgnoreCase)))
                {
                    obj[key] = "[REDACTED]";
                }
                else if (obj[key] is JsonValue val && val.TryGetValue<string>(out var strVal))
                {
                    var sanitized = RedactInlineSecrets(strVal);
                    if (!string.Equals(sanitized, strVal, StringComparison.Ordinal))
                    {
                        obj[key] = sanitized;
                    }
                }
                else if (obj[key] is { } child)
                {
                    RedactNode(child);
                }
            }
        }
        else if (node is JsonArray arr)
        {
            for (var i = 0; i < arr.Count; i++)
            {
                if (arr[i] is JsonValue val && val.TryGetValue<string>(out var strVal))
                {
                    var sanitized = RedactInlineSecrets(strVal);
                    if (!string.Equals(sanitized, strVal, StringComparison.Ordinal))
                    {
                        arr[i] = sanitized;
                    }
                }
                else if (arr[i] is { } item)
                {
                    RedactNode(item);
                }
            }
        }
    }

    private static string? RedactInlineSecrets(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return text;
        }

        var result = BearerTokenPattern.Replace(text, "Bearer [REDACTED]");
        result = RawJwtPattern.Replace(result, "[REDACTED_JWT]");
        result = InlineSecretPattern.Replace(result, "$1$2[REDACTED]");
        return result;
    }
}

public sealed class PersonnelCodeGenerator : IPersonnelCodeGenerator
{
    private readonly AbresanDbContext _db;

    public PersonnelCodeGenerator(AbresanDbContext db)
    {
        _db = db;
    }

    public async Task<string> GenerateNextAsync(CancellationToken cancellationToken = default)
    {
        var nextValue = await _db.Database
            .SqlQueryRaw<long>("SELECT nextval('personnel_code_seq') AS \"Value\"")
            .SingleAsync(cancellationToken);

        return $"ABR-{nextValue:D5}";
    }
}

public sealed class DatabaseIdempotencyStore : IIdempotencyStore
{
    private readonly AbresanDbContext _db;
    private readonly IDateTimeProvider _clock;

    public DatabaseIdempotencyStore(AbresanDbContext db, IDateTimeProvider clock)
    {
        _db = db;
        _clock = clock;
    }

    public async Task<IdempotencySnapshot?> GetAsync(string key, string path, CancellationToken cancellationToken = default)
    {
        var now = _clock.UtcNow;
        var record = await _db.IdempotencyRecords
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.IdempotencyKey == key && r.RequestPath == path && r.ExpiresAtUtc > now, cancellationToken);

        return record is null
            ? null
            : new IdempotencySnapshot(record.IdempotencyKey, record.RequestPath, record.RequestHash, record.ResponseStatusCode, record.ResponseBodyJson);
    }

    public async Task SaveAsync(IdempotencySnapshot snapshot, TimeSpan ttl, CancellationToken cancellationToken = default)
    {
        var now = _clock.UtcNow;
        var existing = await _db.IdempotencyRecords
            .FirstOrDefaultAsync(r => r.IdempotencyKey == snapshot.IdempotencyKey && r.RequestPath == snapshot.RequestPath, cancellationToken);

        if (existing is not null)
        {
            return;
        }

        _db.IdempotencyRecords.Add(new IdempotencyRecord
        {
            IdempotencyKey = snapshot.IdempotencyKey,
            RequestPath = snapshot.RequestPath,
            RequestHash = snapshot.RequestHash,
            ResponseStatusCode = snapshot.ResponseStatusCode,
            ResponseBodyJson = snapshot.ResponseBodyJson,
            CreatedAtUtc = now,
            ExpiresAtUtc = now.Add(ttl)
        });

        await _db.SaveChangesAsync(cancellationToken);
    }
}
