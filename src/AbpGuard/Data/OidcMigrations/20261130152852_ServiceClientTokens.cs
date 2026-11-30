using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AbpGuard.Data.OidcMigrations
{
    /// <inheritdoc />
    public partial class ServiceClientTokens : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateIndex(
                name: "IX_oidc_tokens_ApplicationId_CreationDate",
                schema: "guard",
                table: "oidc_tokens",
                columns: new[] { "ApplicationId", "CreationDate" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_oidc_tokens_ApplicationId_CreationDate",
                schema: "guard",
                table: "oidc_tokens");
        }
    }
}
