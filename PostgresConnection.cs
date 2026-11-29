using Npgsql;

static class PostgresConnection
{
    public static string Parse(string connection)
    {
        if (!connection.StartsWith("postgresql://", StringComparison.OrdinalIgnoreCase) &&
            !connection.StartsWith("postgres://", StringComparison.OrdinalIgnoreCase))
            return connection;

        if (!Uri.TryCreate(connection, UriKind.Absolute, out var uri) ||
            uri.Host.Length == 0 || uri.AbsolutePath.Trim('/').Length == 0)
            throw new InvalidOperationException("Informe a URL PostgreSQL completa do banco.");

        var credentials = uri.UserInfo.Split(':', 2);
        if (credentials.Length != 2 || credentials[0].Length == 0 || credentials[1].Length == 0)
            throw new InvalidOperationException("A URL PostgreSQL deve incluir usuário e senha.");

        return new NpgsqlConnectionStringBuilder
        {
            Host = uri.IdnHost,
            Port = uri.Port < 0 ? 5432 : uri.Port,
            Database = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/')),
            Username = Uri.UnescapeDataString(credentials[0]),
            Password = Uri.UnescapeDataString(credentials[1]),
            SslMode = SslMode.VerifyFull
        }.ConnectionString;
    }
}
