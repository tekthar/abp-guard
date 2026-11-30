using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbpGuard.Data.Migrations
{
    /// <inheritdoc />
    public partial class ServiceClientAddressLocks : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "FailedCount",
                schema: "guard",
                table: "service_clients");

            migrationBuilder.DropColumn(
                name: "FailedSince",
                schema: "guard",
                table: "service_clients");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "FailedCount",
                schema: "guard",
                table: "service_clients",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<DateTime>(
                name: "FailedSince",
                schema: "guard",
                table: "service_clients",
                type: "timestamp with time zone",
                nullable: true);
        }
    }
}
