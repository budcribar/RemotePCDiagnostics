namespace RemotePCDiagnostics.Core.Osquery;

/// <summary>The osquery tables a check written as data may read, and the reader that finds which tables a query uses.</summary>
public static class OsqueryTables
{
    /// <summary>
    /// Hardware, Windows, program, service, driver and network state. A table goes on this list only when it reads fixed facts about the PC:
    /// not files, registry keys or event logs picked by the query, not a person's activity, and nothing outside the PC.
    /// </summary>
    public static readonly IReadOnlySet<string> Allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // Hardware and firmware
        "battery", "chassis_info", "cpu_info", "cpuid", "disk_info", "intel_me_info", "logical_drives", "memory_devices",
        "physical_disk_performance", "platform_info", "secureboot", "system_info", "tpm_info", "video_info", "wmi_bios_info",
        // Windows
        "bitlocker_info", "deviceguard_status", "kernel_info", "kva_speculative_info", "os_version", "patches", "time", "uptime",
        "windows_optional_features", "windows_security_center", "windows_security_products", "windows_update_history",
        // Programs, services and drivers
        "drivers", "processes", "programs", "scheduled_tasks", "services", "startup_items",
        // Network
        "arp_cache", "connectivity", "etc_hosts", "etc_protocols", "etc_services", "interface_addresses", "interface_details",
        "listening_ports", "routes", "windows_firewall_rules",
    };

    /// <summary>What's wrong with the tables <paramref name="sql"/> reads, or null when each is on the list. SQL it can't read is refused.</summary>
    public static string? Problem(string sql)
    {
        if (Tokenize(sql) is not { } tokens) return "the query has text that can't be read as SQL";
        return new Reader(tokens).Problem();
    }

    private enum Kind { Word, Quoted, Text, Symbol, End }

    /// <summary>A bare word, a quoted name ("x", `x`, [x]), a text value ('x') or a one-character symbol.</summary>
    private readonly record struct Token(Kind Kind, string Value)
    {
        /// <summary>A quoted name is never a keyword.</summary>
        public bool Is(string keyword) => Kind == Kind.Word && Value.Equals(keyword, StringComparison.OrdinalIgnoreCase);
        public bool IsAny(string[] keywords) => Kind == Kind.Word && keywords.Contains(Value, StringComparer.OrdinalIgnoreCase);
        public bool IsSymbol(char c) => Kind == Kind.Symbol && Value[0] == c;
    }

    /// <summary>The tokens SQLite would see, without white space and comments. Null for an open quote or comment, or an unexpected character.</summary>
    private static List<Token>? Tokenize(string sql)
    {
        const string symbols = "(),.*+-/%<>=!|&~";
        static bool IsWordChar(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';
        var tokens = new List<Token>();
        var i = 0;
        while (i < sql.Length)
        {
            var c = sql[i];
            var next = i + 1 < sql.Length ? sql[i + 1] : '\0';
            if (c is ' ' or '\t' or '\r' or '\n') i++;
            else if (c == '-' && next == '-')
            {
                var end = sql.IndexOf('\n', i);
                i = end < 0 ? sql.Length : end + 1;
            }
            else if (c == '/' && next == '*')
            {
                var end = sql.IndexOf("*/", i + 2, StringComparison.Ordinal);
                if (end < 0) return null;
                i = end + 2;
            }
            else if (c == '[')
            {
                var end = sql.IndexOf(']', i);
                if (end < 0) return null;
                tokens.Add(new(Kind.Quoted, sql[(i + 1)..end]));
                i = end + 1;
            }
            else if (c is '"' or '`' or '\'')
            {
                // Inside quotes the quote character is written twice.
                var end = sql.IndexOf(c, i + 1);
                while (end >= 0 && end + 1 < sql.Length && sql[end + 1] == c) end = sql.IndexOf(c, end + 2);
                if (end < 0) return null;
                tokens.Add(new(c == '\'' ? Kind.Text : Kind.Quoted, sql[(i + 1)..end].Replace(new string(c, 2), c.ToString())));
                i = end + 1;
            }
            else if (IsWordChar(c))
            {
                var start = i;
                while (i < sql.Length && IsWordChar(sql[i])) i++;
                tokens.Add(new(Kind.Word, sql[start..i]));
            }
            else if (symbols.Contains(c))
            {
                tokens.Add(new(Kind.Symbol, c.ToString()));
                i++;
            }
            else return null;
        }
        return tokens;
    }

    /// <summary>
    /// Follows a SELECT and looks at each place SQLite takes a table name: after FROM, JOIN and IN, and after a comma or an opening bracket
    /// in a FROM list.
    /// </summary>
    private sealed class Reader(List<Token> tokens)
    {
        /// <summary>The keywords that end a FROM list. All are reserved in SQLite, so none can be an alias.</summary>
        private static readonly string[] FromEnds = ["select", "values", "where", "group", "having", "order", "limit", "union", "intersect", "except"];

        private readonly HashSet<string> _named = new(StringComparer.OrdinalIgnoreCase);
        private int _i;

        private Token Peek(int ahead = 0) => _i + ahead < tokens.Count ? tokens[_i + ahead] : new(Kind.End, "");

        public string? Problem()
        {
            if (Peek().Is("with"))
            {
                _i++;
                if (Peek().Is("recursive")) _i++;
                do
                {
                    if (ReadNamedQuery() is { } p) return p;
                } while (TakeSymbol(','));
            }
            if (!Peek().Is("select")) return "the query must be a SELECT";
            return ReadLevel(inFrom: false) ?? (Peek().Kind == Kind.End ? null : Unreadable);
        }

        private const string Unreadable = "the query's tables can't be read";

        private bool TakeSymbol(char c)
        {
            if (!Peek().IsSymbol(c)) return false;
            _i++;
            return true;
        }

        /// <summary>One "name (columns) AS (SELECT …)" of the leading WITH. Later parts of the query may read it by name.</summary>
        private string? ReadNamedQuery()
        {
            var name = Peek();
            if (name.Kind is not (Kind.Word or Kind.Quoted)) return Unreadable;
            _i++;
            _named.Add(name.Value);
            if (TakeSymbol('(') && (ReadLevel(inFrom: false) is not null || !TakeSymbol(')'))) return Unreadable;
            if (!Peek().Is("as")) return Unreadable;
            _i++;
            if (Peek().Is("not")) _i++;
            if (Peek().Is("materialized")) _i++;
            if (!TakeSymbol('(')) return Unreadable;
            return ReadLevel(inFrom: false) ?? (TakeSymbol(')') ? null : Unreadable);
        }

        /// <summary>Reads up to the closing bracket of this level (not consumed) or the end.</summary>
        private string? ReadLevel(bool inFrom)
        {
            var tableNext = inFrom;
            while (true)
            {
                var t = Peek();
                if (t.Kind == Kind.End || t.IsSymbol(')')) return tableNext ? Unreadable : null;
                if (t.IsAny(FromEnds))
                {
                    if (tableNext && !t.IsAny(["select", "values"])) return Unreadable;
                    inFrom = tableNext = false;
                    _i++;
                }
                else if (TakeSymbol('('))
                {
                    if (ReadLevel(inFrom: tableNext) is { } p) return p;
                    if (!TakeSymbol(')')) return Unreadable;
                    tableNext = false;
                }
                else if (tableNext)
                {
                    if (ReadTable() is { } p) return p;
                    tableNext = false;
                }
                else if (t.Is("with")) return "the query may use WITH only at its start";
                else if (t.Is("from") || t.Is("join"))
                {
                    inFrom = tableNext = true;
                    _i++;
                }
                else if (t.Is("in"))
                {
                    // IN (…) is a list or a SELECT; IN name is a table.
                    _i++;
                    if (!Peek().IsSymbol('(') && ReadTable() is { } p) return p;
                }
                else if (t.IsSymbol(','))
                {
                    tableNext = inFrom;
                    _i++;
                }
                else
                {
                    if (t.Kind is Kind.Word or Kind.Quoted && Peek(1).IsSymbol('(') && t.Value.Equals("carve", StringComparison.OrdinalIgnoreCase))
                        return "the query uses a function checks may not use: carve";
                    _i++;
                }
            }
        }

        /// <summary>A table name, with or without "main." in front. SQLite also takes 'x' as a name here.</summary>
        private string? ReadTable()
        {
            var t = Peek();
            if (t.Kind is Kind.Symbol or Kind.End) return Unreadable;
            _i++;
            var qualified = Peek().IsSymbol('.');
            if (qualified)
            {
                _i++;
                t = Peek();
                if (t.Kind is Kind.Symbol or Kind.End) return Unreadable;
                _i++;
            }
            if (!qualified && _named.Contains(t.Value) || Allowed.Contains(t.Value)) return null;
            return $"the query uses a table checks may not use: {t.Value}";
        }
    }
}
