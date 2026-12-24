using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Tests;

public class OsqueryTablesTests
{
    [Theory]
    [InlineData("SELECT 1")]
    [InlineData("select Name from SERVICES")]
    [InlineData("SELECT s.name FROM main.services AS s WHERE s.name IN ('file', 'registry')")]
    [InlineData("SELECT * FROM \"services\" JOIN [processes] USING (pid, name) LEFT JOIN `programs` p ON p.name = 'it''s'")]
    [InlineData("SELECT * FROM (services s, processes p), (SELECT 1 AS file)")]
    [InlineData("SELECT name AS file, path AS hash FROM services -- FROM file\nORDER BY 1, 2")]
    [InlineData("SELECT name /* , file */ FROM services WHERE pid IN (SELECT pid FROM processes) GROUP BY name, path HAVING count(*) > 1.5 LIMIT 5")]
    [InlineData("SELECT * FROM services s JOIN processes p ON s.pid = p.pid AND coalesce(p.name, '') != '', uptime")]
    [InlineData("SELECT name FROM services UNION ALL SELECT name FROM programs ORDER BY name")]
    [InlineData("WITH a(x, y) AS (SELECT name, pid FROM services), b AS NOT MATERIALIZED (SELECT * FROM a) SELECT * FROM b, a WHERE x IN a")]
    [InlineData("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5) SELECT i FROM n")]
    [InlineData("SELECT CASE WHEN free_space * 100 / size < 10 THEN 'low' ELSE 'ok' END AS state FROM logical_drives")]
    public void A_query_on_listed_tables_is_accepted(string sql) => Assert.Null(OsqueryTables.Problem(sql));

    [Theory]
    [InlineData("SELECT * FROM file")]
    [InlineData("SELECT * FROM FILE")]
    [InlineData("SELECT * FROM main.file")]
    [InlineData("SELECT * FROM main . \"file\"")]
    [InlineData("SELECT * FROM \"file\"")]
    [InlineData("SELECT * FROM `file`")]
    [InlineData("SELECT * FROM [file]")]
    [InlineData("SELECT * FROM 'file'")]
    [InlineData("SELECT * FROM/**/file")]
    [InlineData("SELECT * FROM -- services\n file")]
    [InlineData("SELECT * FROM services, file")]
    [InlineData("SELECT * FROM services window, file")]
    [InlineData("SELECT * FROM services s JOIN processes p ON s.pid = p.pid, file")]
    [InlineData("SELECT * FROM services NATURAL JOIN file")]
    [InlineData("SELECT * FROM ((file))")]
    [InlineData("SELECT * FROM services JOIN (processes, file)")]
    [InlineData("SELECT * FROM (SELECT * FROM (SELECT * FROM file))")]
    [InlineData("SELECT (SELECT path FROM file) FROM services")]
    [InlineData("SELECT * FROM services WHERE EXISTS (SELECT 1 FROM file)")]
    [InlineData("SELECT * FROM services WHERE name IN file")]
    [InlineData("SELECT * FROM services WHERE name NOT IN main.'file'")]
    [InlineData("SELECT * FROM services ORDER BY (SELECT path FROM file)")]
    [InlineData("SELECT * FROM services UNION SELECT * FROM file")]
    [InlineData("WITH a AS (SELECT * FROM file) SELECT * FROM a")]
    [InlineData("WITH a AS (SELECT 1), b AS (SELECT * FROM a, file) SELECT * FROM b")]
    [InlineData("WITH file AS (SELECT 1) SELECT * FROM main.file")]
    public void A_table_off_the_list_is_named_wherever_it_is_read(string sql) =>
        Assert.Equal("the query uses a table checks may not use: file", OsqueryTables.Problem(sql), ignoreCase: true);

    [Theory]
    [InlineData("SELECT * FROM services WHERE name = 'x")]
    [InlineData("SELECT * FROM services /* x")]
    [InlineData("SELECT * FROM\uFEFFservices")]
    [InlineData("SELECT * FROM services WHERE name = ?")]
    [InlineData("SELECT * FROM")]
    [InlineData("SELECT * FROM (services")]
    [InlineData("SELECT * FROM services)")]
    [InlineData("SELECT * FROM (WITH a AS (SELECT 1) SELECT * FROM a)")]
    [InlineData("SELECT carve(path) FROM services")]
    [InlineData("SELECT \"carve\" (path) FROM services")]
    public void Sql_it_cant_follow_is_refused(string sql) => Assert.NotNull(OsqueryTables.Problem(sql));

    [Theory]
    [InlineData("curl"), InlineData("curl_certificate"), InlineData("carves"), InlineData("file"), InlineData("hash"), InlineData("yara")]
    [InlineData("registry"), InlineData("shell_history"), InlineData("powershell_events"), InlineData("windows_events"), InlineData("windows_eventlog")]
    [InlineData("sqlite_master"), InlineData("pragma_table_list")]
    public void These_tables_stay_off_the_list(string table) => Assert.DoesNotContain(table, OsqueryTables.Allowed);

    [Fact]
    public void Osquery_is_told_the_list_only_when_there_is_one()
    {
        Assert.Equal(["--disable_extensions", "--json", "SELECT 1"], OsqueryRunner.BuildArguments("SELECT 1"));
        Assert.Equal(["--disable_extensions", "--enable_tables=uptime", "--json", "SELECT 1"],
            OsqueryRunner.BuildArguments("SELECT 1", new HashSet<string> { "uptime" }));
    }
}
