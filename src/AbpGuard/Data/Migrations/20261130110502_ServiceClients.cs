using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbpGuard.Data.Migrations
{
    /// <inheritdoc />
    public partial class ServiceClients : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "service_clients",
                schema: "guard",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    AccountId = table.Column<Guid>(type: "uuid", nullable: false),
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    ClientId = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    ApplicationId = table.Column<Guid>(type: "uuid", nullable: false),
                    SecretHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    SecretPrefix = table.Column<string>(type: "character varying(32)", maxLength: 32, nullable: false),
                    SecretMadeAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    PreviousSecretHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    PreviousSecretEndsAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    Access = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    ResourceIds = table.Column<List<Guid>>(type: "uuid[]", nullable: true),
                    Tools = table.Column<List<string>>(type: "text[]", nullable: true),
                    CreatedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: false),
                    CreatedBy = table.Column<Guid>(type: "uuid", nullable: false),
                    LastUsedAt = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    LastUsedFrom = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: true),
                    RecentAddresses = table.Column<List<string>>(type: "text[]", nullable: false),
                    FailedCount = table.Column<int>(type: "integer", nullable: false),
                    FailedSince = table.Column<DateTime>(type: "timestamp with time zone", nullable: true),
                    LockedUntil = table.Column<DateTime>(type: "timestamp with time zone", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_service_clients", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_service_clients_AccountId",
                schema: "guard",
                table: "service_clients",
                column: "AccountId");

            migrationBuilder.CreateIndex(
                name: "IX_service_clients_ApplicationId",
                schema: "guard",
                table: "service_clients",
                column: "ApplicationId",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_service_clients_ClientId",
                schema: "guard",
                table: "service_clients",
                column: "ClientId",
                unique: true);

            // A name is unique within its account, ignoring case: ServiceClientManager checks it, and this holds it when two
            // servers make the same name at once. EF has no model for an expression index, so it's here alone.
            migrationBuilder.Sql("""CREATE UNIQUE INDEX "IX_service_clients_AccountId_lower_Name" ON guard.service_clients ("AccountId", lower("Name"));""");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "service_clients",
                schema: "guard");
        }
    }
}
