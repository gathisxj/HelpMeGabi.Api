using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Npgsql;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args.Where(arg => arg != "--import-sqlite").ToArray());
builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = 256 * 1024);
var postgres = builder.Configuration.GetConnectionString("Postgres");
var siteOrigin = builder.Configuration["SiteOrigin"]?.TrimEnd('/');
if (builder.Configuration.GetValue<bool>("Deployment:Hosted") &&
    (string.IsNullOrWhiteSpace(postgres) || string.IsNullOrWhiteSpace(siteOrigin)))
    throw new InvalidOperationException("Configure ConnectionStrings__Postgres e SiteOrigin para publicar a API.");

if (!string.IsNullOrWhiteSpace(postgres))
{
    builder.Services.AddDbContext<SupportDb>(options => options.UseNpgsql(PostgresConnection.Parse(postgres)));
    builder.Services.AddDataProtection().SetApplicationName("helpme_gabi")
        .PersistKeysToDbContext<SupportDb>();
}
else
{
    var database = builder.Configuration["DatabasePath"] ??
        Path.Combine(builder.Environment.ContentRootPath, "data", "helpme_gabi.db");
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(database))!);
    var connection = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database };
    builder.Services.AddDbContext<SupportDb>(options => options.UseSqlite(connection.ToString()));
}
if (siteOrigin is not null)
{
    if (!Uri.TryCreate(siteOrigin, UriKind.Absolute, out var origin) || origin.Scheme != "https" ||
        !string.Equals(origin.GetLeftPart(UriPartial.Authority), siteOrigin, StringComparison.OrdinalIgnoreCase) ||
        origin.UserInfo.Length != 0)
        throw new InvalidOperationException("SiteOrigin deve ser a origem HTTPS do site, sem caminho.");

    builder.Services.AddCors(options => options.AddDefaultPolicy(policy => policy.WithOrigins(siteOrigin)
        .WithMethods("GET", "POST", "PUT", "PATCH").WithHeaders("Authorization", "Content-Type", "X-HelpMeGabi")));
}
builder.Services.AddIdentity<IdentityUser, IdentityRole>(options =>
{
    options.Password.RequiredLength = 10;
    options.Password.RequireNonAlphanumeric = false;
    options.User.RequireUniqueEmail = true;
}).AddEntityFrameworkStores<SupportDb>();
builder.Services.ConfigureApplicationCookie(options =>
{
    options.Cookie.Name = "HelpMeGabi.Session";
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = builder.Environment.IsDevelopment()
        ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
    options.ExpireTimeSpan = TimeSpan.FromHours(8);
});
builder.Services.AddAuthentication()
    .AddBearerToken(IdentityConstants.BearerScheme, options =>
        options.BearerTokenExpiration = TimeSpan.FromHours(2))
    .AddPolicyScheme("HelpMeGabi", null, options =>
        options.ForwardDefaultSelector = context => context.Request.Headers.ContainsKey("Authorization")
            ? IdentityConstants.BearerScheme : IdentityConstants.ApplicationScheme);
builder.Services.AddAuthorization(options =>
{
    options.DefaultPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder("HelpMeGabi")
        .RequireAuthenticatedUser().Build();
    options.AddPolicy("Requester", policy => policy.RequireAuthenticatedUser()
        .RequireAssertion(context => !context.User.IsInRole("Support")));
    options.AddPolicy("Support", policy => policy.RequireRole("Support"));
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.AddPolicy("login", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "local",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();
if (args.Contains("--import-sqlite", StringComparer.Ordinal))
{
    await SqliteImport.RunAsync(app);
    return;
}

await InitializeAsync(app);
if (siteOrigin is not null)
    app.UseCors();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsHead(context.Request.Method) &&
        context.Request.Headers["X-HelpMeGabi"] != "web")
    {
        context.Response.StatusCode = 400;
        return;
    }
    await next();
});
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

var api = app.MapGroup("/api");
api.MapGet("/health", () => Results.Ok(new { status = "ok" }));
var inviteCode = builder.Configuration["Support:InviteCode"];
var inviteHash = string.IsNullOrWhiteSpace(inviteCode) ? null : HashInvite(inviteCode);

api.MapPost("/register", async (Registration input, UserManager<IdentityUser> users, SupportDb db) =>
{
    var email = input.Email?.Trim();
    if (email is null || email.Length > 254 || !new EmailAddressAttribute().IsValid(email) ||
        input.Password is not { Length: >= 10 and <= 128 } ||
        !input.Password.Any(char.IsUpper) || !input.Password.Any(char.IsLower) || !input.Password.Any(char.IsDigit))
        return Error("Informe um e-mail válido e uma senha de 10 a 128 caracteres com maiúscula, minúscula e número.");

    var displayName = input.DisplayName?.Trim();
    if (displayName is not null && !ValidName(displayName))
        return Error("Informe um nome de exibição com 2 a 60 caracteres.");

    if (input.Profile is not (null or "client" or "agent"))
        return Error("Selecione Cliente ou Atendente.");

    var agent = input.Profile == "agent";
    if (agent && (inviteHash is null || input.InviteCode is not { Length: > 0 and <= 128 } submitted ||
        !CryptographicOperations.FixedTimeEquals(inviteHash, HashInvite(submitted))))
        return Error("Informe um código de convite de atendente válido.");

    await using var transaction = await db.Database.BeginTransactionAsync();
    var account = new IdentityUser { UserName = email, Email = email };
    var result = await users.CreateAsync(account, input.Password);
    if (result.Succeeded && agent)
        result = await users.AddToRoleAsync(account, "Support");
    if (!result.Succeeded)
        return Error("Não foi possível criar a conta com os dados informados.");

    if (displayName is not null)
    {
        db.Profiles.Add(new UserProfile { UserId = account.Id, DisplayName = displayName });
        await db.SaveChangesAsync();
    }
    await transaction.CommitAsync();
    return Results.NoContent();
}).RequireRateLimiting("login");

api.MapPost("/login", async (Credentials input, SignInManager<IdentityUser> signIn) =>
{
    if (input.Email is not { Length: <= 254 } || input.Password is not { Length: <= 128 })
        return Error("Informe o e-mail e a senha.");

    var tokenLogin = signIn.Context.Request.Query["mode"] == "token";
    if (tokenLogin)
        signIn.AuthenticationScheme = IdentityConstants.BearerScheme;

    var result = await signIn.PasswordSignInAsync(input.Email.Trim(), input.Password, false, true);
    return result.Succeeded ? (tokenLogin ? Results.Empty : Results.NoContent()) :
        Results.Json(new { message = "E-mail ou senha inválidos, ou acesso temporariamente bloqueado." }, statusCode: 401);
}).RequireRateLimiting("login");

var session = api.MapGroup("").RequireAuthorization();
session.MapGet("/me", async (ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    var userId = UserId(user);
    var profile = await db.Profiles.Where(profile => profile.UserId == userId)
        .Select(profile => new { profile.DisplayName, HasPhoto = profile.Photo != null })
        .SingleOrDefaultAsync(cancellation);
    return new
    {
        email = user.Identity!.Name,
        agent = user.IsInRole("Support"),
        displayName = profile?.DisplayName,
        hasPhoto = profile?.HasPhoto ?? false
    };
});
session.MapPut("/me/profile", async (ProfileInput input, ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    var name = input.DisplayName?.Trim();
    if (!ValidName(name))
        return Error("Informe um nome de exibição com 2 a 60 caracteres.");
    if (input.Photo is { } photo && (input.RemovePhoto || !ValidPhoto(photo)))
        return Error("Envie uma foto JPEG de até 150 KB.");

    object photoParameter = db.Database.IsNpgsql()
        ? new NpgsqlParameter("photo", NpgsqlTypes.NpgsqlDbType.Bytea) { Value = (object?)input.Photo ?? DBNull.Value }
        : new Microsoft.Data.Sqlite.SqliteParameter("photo", (object?)input.Photo ?? DBNull.Value);
    await db.Database.ExecuteSqlInterpolatedAsync($"""
        INSERT INTO "UserProfiles" ("UserId", "DisplayName", "Photo")
        VALUES ({UserId(user)}, {name}, {photoParameter})
        ON CONFLICT("UserId") DO UPDATE SET "DisplayName" = excluded."DisplayName",
            "Photo" = CASE WHEN {input.RemovePhoto} THEN NULL ELSE COALESCE(excluded."Photo", "UserProfiles"."Photo") END
        """, cancellation);
    return Results.NoContent();
});
session.MapGet("/me/photo", async (ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    var userId = UserId(user);
    var photo = await db.Profiles.Where(profile => profile.UserId == userId)
        .Select(profile => profile.Photo).SingleOrDefaultAsync(cancellation);
    return photo is null ? Results.NotFound() : Results.File(photo, "image/jpeg");
});
session.MapPost("/logout", async (SignInManager<IdentityUser> signIn) =>
{
    await signIn.SignOutAsync();
    return Results.NoContent();
});

var tickets = session.MapGroup("/tickets");
tickets.MapGet("", async (ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    return await VisibleTickets(db, user).OrderByDescending(ticket => ticket.Id)
        .Select(ticket => new TicketView(ticket.Id, ticket.Title, ticket.Description, ticket.Category,
            ticket.Priority, ticket.Status,
            db.Profiles.Where(profile => profile.UserId == ticket.OwnerId).Select(profile => profile.DisplayName)
                .FirstOrDefault() ?? ticket.Requester, ticket.CreatedAt,
            db.Replies.Count(reply => reply.TicketId == ticket.Id)))
        .ToListAsync(cancellation);
});
tickets.MapPost("", async (NewTicket input, ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    var title = input.Title?.Trim();
    var description = input.Description?.Trim();
    if (title is not { Length: >= 3 and <= 120 } || description is not { Length: >= 5 and <= 3000 } ||
        input.Category is not ("Acesso" or "Equipamento" or "Software" or "Rede" or "Outro") ||
        input.Priority is not ("Baixa" or "Normal" or "Alta"))
        return Error("Confira o assunto, a descrição, a categoria e a prioridade.");

    var ticket = new Ticket
    {
        Title = title, Description = description, Category = input.Category, Priority = input.Priority,
        OwnerId = user.FindFirstValue(ClaimTypes.NameIdentifier)!, Requester = user.Identity!.Name!
    };
    db.Tickets.Add(ticket);
    await db.SaveChangesAsync(cancellation);
    return Results.Json(new { ticket.Id }, statusCode: 201);
}).RequireAuthorization("Requester");
tickets.MapPatch("/{id:int}/status", async (int id, StatusChange input, SupportDb db, CancellationToken cancellation) =>
{
    if (input.Status is not ("Aberto" or "Em atendimento" or "Resolvido"))
        return Error("Selecione um status válido.");

    var changed = await db.Tickets.Where(ticket => ticket.Id == id)
        .ExecuteUpdateAsync(update => update.SetProperty(ticket => ticket.Status, input.Status), cancellation);
    return changed == 0 ? Results.NotFound() : Results.NoContent();
}).RequireAuthorization("Support");

tickets.MapGet("/{id:int}/replies", async (int id, ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    if (!await VisibleTickets(db, user).AnyAsync(ticket => ticket.Id == id, cancellation))
        return Results.NotFound();

    var userId = UserId(user);
    return Results.Ok(await db.Replies.Where(reply => reply.TicketId == id).OrderBy(reply => reply.Id)
        .Select(reply => new ReplyView(reply.Id, reply.Message,
            db.Profiles.Where(profile => profile.UserId == reply.AuthorId).Select(profile => profile.DisplayName)
                .FirstOrDefault() ?? reply.AuthorName,
            reply.IsAgent, reply.AuthorId == userId, reply.CreatedAt))
        .ToListAsync(cancellation));
});
tickets.MapPost("/{id:int}/replies", async (int id, ReplyInput input, ClaimsPrincipal user, SupportDb db, CancellationToken cancellation) =>
{
    if (!await VisibleTickets(db, user).AnyAsync(ticket => ticket.Id == id, cancellation))
        return Results.NotFound();
    if (input.Message?.Trim() is not { Length: > 0 and <= 2000 } message)
        return Error("Escreva uma resposta com 1 a 2.000 caracteres.");

    var authorId = UserId(user);
    var profileName = await db.Profiles.Where(profile => profile.UserId == authorId)
        .Select(profile => profile.DisplayName).FirstOrDefaultAsync(cancellation);
    var reply = new TicketReply
    {
        TicketId = id, AuthorId = authorId, AuthorName = profileName ?? user.Identity!.Name!,
        IsAgent = user.IsInRole("Support"), Message = message
    };
    db.Replies.Add(reply);
    await db.SaveChangesAsync(cancellation);
    return Results.Json(new ReplyView(reply.Id, reply.Message, reply.AuthorName, reply.IsAgent, true, reply.CreatedAt),
        statusCode: 201);
});

api.MapPost("/chat", (ChatInput input) =>
{
    if (input.Message?.Trim() is not { Length: > 0 and <= 500 } message)
        return Error("Escreva uma mensagem com até 500 caracteres.");

    return Results.Ok(SupportChat.Reply(message));
});

app.Run();

static string UserId(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.NameIdentifier)!;

static IQueryable<Ticket> VisibleTickets(SupportDb db, ClaimsPrincipal user)
{
    var userId = UserId(user);
    return user.IsInRole("Support") ? db.Tickets.AsNoTracking() :
        db.Tickets.AsNoTracking().Where(ticket => ticket.OwnerId == userId);
}

static bool ValidName(string? name) => name is { Length: >= 2 and <= 60 } && !name.Any(char.IsControl);

static bool ValidPhoto(byte[] photo) =>
    photo.Length is >= 5 and <= 150 * 1024 &&
    photo[0] == 0xff && photo[1] == 0xd8 && photo[2] == 0xff &&
    photo[^2] == 0xff && photo[^1] == 0xd9;

static byte[] HashInvite(string code) => SHA256.HashData(Encoding.UTF8.GetBytes(code));

static IResult Error(string message) => Results.BadRequest(new { message });

static async Task InitializeAsync(WebApplication app)
{
    using var scope = app.Services.CreateScope();
    var services = scope.ServiceProvider;
    var database = services.GetRequiredService<SupportDb>().Database;
    await database.EnsureCreatedAsync();
    if (database.IsSqlite())
        await database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS UserProfiles (
            UserId TEXT NOT NULL PRIMARY KEY REFERENCES AspNetUsers(Id) ON DELETE CASCADE,
            DisplayName TEXT NOT NULL,
            Photo BLOB NULL
        );
        CREATE TABLE IF NOT EXISTS TicketReplies (
            Id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
            TicketId INTEGER NOT NULL REFERENCES Tickets(Id) ON DELETE CASCADE,
            AuthorId TEXT NOT NULL,
            AuthorName TEXT NOT NULL,
            IsAgent INTEGER NOT NULL,
            Message TEXT NOT NULL,
            CreatedAt TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_TicketReplies_TicketId_Id ON TicketReplies(TicketId, Id);
        """);
    var roles = services.GetRequiredService<RoleManager<IdentityRole>>();
    var users = services.GetRequiredService<UserManager<IdentityUser>>();
    if (!await roles.RoleExistsAsync("Support"))
        Check(await roles.CreateAsync(new IdentityRole("Support")));

    var email = app.Configuration["Support:Email"]?.Trim();
    var password = app.Configuration["Support:Password"];
    if (string.IsNullOrWhiteSpace(email) && string.IsNullOrWhiteSpace(password))
        return;
    if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password) ||
        !new EmailAddressAttribute().IsValid(email))
        throw new InvalidOperationException("Configure um e-mail e uma senha válidos para a conta de suporte.");

    await using var transaction = await database.BeginTransactionAsync();
    var agent = await users.FindByNameAsync(email);
    if (agent is null)
    {
        agent = new IdentityUser { Email = email, UserName = email };
        Check(await users.CreateAsync(agent, password));
    }
    else if (!await users.IsInRoleAsync(agent, "Support"))
    {
        throw new InvalidOperationException("O e-mail de suporte já pertence a uma conta comum. Use outro e-mail.");
    }

    if (!await users.IsInRoleAsync(agent, "Support"))
        Check(await users.AddToRoleAsync(agent, "Support"));
    await transaction.CommitAsync();

    static void Check(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join(" ", result.Errors.Select(error => error.Description)));
    }
}

record Registration(string? Email, string? Password, string? Profile, string? InviteCode, string? DisplayName);
record Credentials(string? Email, string? Password);
record NewTicket(string? Title, string? Description, string? Category, string? Priority);
record StatusChange(string? Status);
record ChatInput(string? Message);
record TicketView(int Id, string Title, string Description, string Category, string Priority, string Status,
    string Requester, DateTime CreatedAt, int ReplyCount);
record ProfileInput(string? DisplayName, byte[]? Photo, bool RemovePhoto);
record ReplyInput(string? Message);
record ReplyView(int Id, string Message, string AuthorName, bool IsAgent, bool Mine, DateTime CreatedAt);

sealed class SupportDb(DbContextOptions<SupportDb> options) : IdentityDbContext(options), IDataProtectionKeyContext
{
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<Ticket> Tickets => Set<Ticket>();
    public DbSet<UserProfile> Profiles => Set<UserProfile>();
    public DbSet<TicketReply> Replies => Set<TicketReply>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.Entity<UserProfile>().ToTable("UserProfiles").HasKey(profile => profile.UserId);
        builder.Entity<UserProfile>().HasOne<IdentityUser>().WithOne().HasForeignKey<UserProfile>(profile => profile.UserId);
        builder.Entity<TicketReply>().ToTable("TicketReplies").HasIndex(reply => new { reply.TicketId, reply.Id });
        builder.Entity<TicketReply>().HasOne<Ticket>().WithMany().HasForeignKey(reply => reply.TicketId);
        builder.Entity<Ticket>().HasIndex(ticket => new { ticket.OwnerId, ticket.Id });
        builder.Entity<Ticket>().HasOne<IdentityUser>().WithMany().HasForeignKey(ticket => ticket.OwnerId);
    }
}

sealed class Ticket
{
    public int Id { get; set; }
    public required string Title { get; set; }
    public required string Description { get; set; }
    public required string Category { get; set; }
    public required string Priority { get; set; }
    public required string OwnerId { get; set; }
    public required string Requester { get; set; }
    public string Status { get; set; } = "Aberto";
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

sealed class UserProfile
{
    public required string UserId { get; set; }
    public required string DisplayName { get; set; }
    public byte[]? Photo { get; set; }
}

sealed class TicketReply
{
    public int Id { get; set; }
    public int TicketId { get; set; }
    public required string AuthorId { get; set; }
    public required string AuthorName { get; set; }
    public bool IsAgent { get; set; }
    public required string Message { get; set; }
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

