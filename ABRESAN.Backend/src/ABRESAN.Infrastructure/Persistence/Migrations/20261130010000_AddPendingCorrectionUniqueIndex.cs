using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace ABRESAN.Infrastructure.Persistence.Migrations
{
    /// <inheritdoc />
    public partial class AddPendingCorrectionUniqueIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // Safety pre-check: inspect existing rows before creating the partial unique index.
            // NEVER delete or auto-modify conflicting rows; abort with an explicit report if duplicates exist.
            migrationBuilder.Sql(
                """
                DO $$
                DECLARE
                    conflict_count integer;
                    conflict_records text;
                BEGIN
                    SELECT COUNT(*), string_agg("AttendanceRecordId"::text, ', ')
                    INTO conflict_count, conflict_records
                    FROM (
                        SELECT "AttendanceRecordId"
                        FROM attendance_correction_requests
                        WHERE "Status" = 1
                        GROUP BY "AttendanceRecordId"
                        HAVING COUNT(*) > 1
                    ) conflicts;

                    IF conflict_count > 0 THEN
                        RAISE EXCEPTION 'Migration aborted without modifying data: % attendance record(s) have multiple Pending correction requests (AttendanceRecordIds: %). Resolve conflicting Pending requests manually before re-running this migration.',
                            conflict_count, conflict_records
                            USING ERRCODE = '23505';
                    END IF;
                END $$;
                """);

            migrationBuilder.CreateIndex(
                name: "UX_attendance_correction_requests_single_pending_per_record",
                table: "attendance_correction_requests",
                column: "AttendanceRecordId",
                unique: true,
                filter: "\"Status\" = 1");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "UX_attendance_correction_requests_single_pending_per_record",
                table: "attendance_correction_requests");
        }
    }
}
