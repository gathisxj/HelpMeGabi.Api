using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

static class SqliteImport
{
    public static async Task RunAsync(WebApplication app)
    {
        using var scope = app.Services.CreateScope();
        var target = scope.ServiceProvider.GetRequiredService<SupportDb>();
        if (!target.Database.IsNpgsql())
            throw new InvalidOperationException("Configure ConnectionStrings__Postgres com o banco de destino.");

        var path = app.Configuration["Import:SqlitePath"];
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new InvalidOperationException("Configure Import__SqlitePath com o caminho do banco local.");

        var connection = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly };
        var options = new DbContextOptionsBuilder<SupportDb>().UseSqlite(connection.ToString()).Options;
        await using var source = new SupportDb(options);
        await source.Database.OpenConnectionAsync();
        await using var sourceTransaction = ((SqliteConnection)source.Database.GetDbConnection()).BeginTransaction(deferred: true);
        await source.Database.UseTransactionAsync(sourceTransaction);

        await target.Database.EnsureCreatedAsync();
        await using var transaction = await target.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable);
        if (await target.Users.AnyAsync() || await target.Tickets.AnyAsync() ||
            await target.Roles.AnyAsync(role => role.NormalizedName != "SUPPORT"))
            throw new InvalidOperationException("A importação precisa de um banco de destino sem contas nem chamados.");

        target.Roles.RemoveRange(await target.Roles.ToListAsync());
        await target.SaveChangesAsync();

        target.Users.AddRange(await source.Users.AsNoTracking().ToListAsync());
        target.Roles.AddRange(await source.Roles.AsNoTracking().ToListAsync());
        await target.SaveChangesAsync();

        target.UserRoles.AddRange(await source.UserRoles.AsNoTracking().ToListAsync());
        target.UserClaims.AddRange(await source.UserClaims.AsNoTracking().ToListAsync());
        target.RoleClaims.AddRange(await source.RoleClaims.AsNoTracking().ToListAsync());
        target.UserLogins.AddRange(await source.UserLogins.AsNoTracking().ToListAsync());
        target.UserTokens.AddRange(await source.UserTokens.AsNoTracking().ToListAsync());

        var tickets = await source.Tickets.AsNoTracking().ToListAsync();
        foreach (var ticket in tickets)
            ticket.CreatedAt = DateTime.SpecifyKind(ticket.CreatedAt, DateTimeKind.Utc);
        target.Tickets.AddRange(tickets);
        if (await HasTableAsync(source, "UserProfiles"))
            target.Profiles.AddRange(await source.Profiles.AsNoTracking().ToListAsync());

        if (await HasTableAsync(source, "TicketReplies"))
        {
            var replies = await source.Replies.AsNoTracking().ToListAsync();
            foreach (var reply in replies)
                reply.CreatedAt = DateTime.SpecifyKind(reply.CreatedAt, DateTimeKind.Utc);
            target.Replies.AddRange(replies);
        }

        await target.SaveChangesAsync();
        await target.Database.ExecuteSqlRawAsync("""
            SELECT setval(pg_get_serial_sequence('"Tickets"', 'Id'), COALESCE(MAX("Id"), 1), COUNT(*) > 0) FROM "Tickets";
            SELECT setval(pg_get_serial_sequence('"TicketReplies"', 'Id'), COALESCE(MAX("Id"), 1), COUNT(*) > 0) FROM "TicketReplies";
            SELECT setval(pg_get_serial_sequence('"AspNetUserClaims"', 'Id'), COALESCE(MAX("Id"), 1), COUNT(*) > 0) FROM "AspNetUserClaims";
            SELECT setval(pg_get_serial_sequence('"AspNetRoleClaims"', 'Id'), COALESCE(MAX("Id"), 1), COUNT(*) > 0) FROM "AspNetRoleClaims";
            """);
        await transaction.CommitAsync();
        Console.WriteLine($"Importação concluída. Chamados copiados: {tickets.Count}.");
    }

    private static async Task<bool> HasTableAsync(SupportDb source, string table) =>
        await source.Database.SqlQuery<int>($"""
            SELECT COUNT(*) AS "Value" FROM sqlite_master WHERE type = 'table' AND name = {table}
            """).SingleAsync() > 0;
}
