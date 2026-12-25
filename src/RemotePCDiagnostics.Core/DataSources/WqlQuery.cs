using System.Globalization;
using System.Text;
using System.Text.Json;

namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>
/// A WQL <c>SELECT … FROM … WHERE …</c>, read just far enough to answer it from rows the app already has (<see cref="DomainSnapshotWmiAdapter"/>).
/// It never leaves the app: the Agent is only asked for typed snapshots.
/// </summary>
public sealed class WqlQuery
{
    private WqlQuery(string className, IReadOnlyList<string> properties, WqlCondition? where)
    {
        ClassName = className;
        Properties = properties;
        Where = where;
    }

    public string ClassName { get; }

    /// <summary>The selected properties; empty for <c>SELECT *</c>.</summary>
    public IReadOnlyList<string> Properties { get; }

    public WqlCondition? Where { get; }

    /// <summary>Every property the query names, selected or filtered on.</summary>
    public IEnumerable<string> NamedProperties => Properties.Concat(Where?.Leaves.Select(l => l.Property) ?? []);

    /// <summary>The query, or null when it isn't a SELECT this can evaluate.</summary>
    public static WqlQuery? Parse(string? wql)
    {
        if (string.IsNullOrWhiteSpace(wql) || Tokenize(wql) is not { } tokens) return null;
        var at = 0;
        bool Word(string word)
        {
            if (at >= tokens.Count || tokens[at].Kind != TokenKind.Word || !tokens[at].Text.Equals(word, StringComparison.OrdinalIgnoreCase)) return false;
            at++;
            return true;
        }
        bool Symbol(string symbol)
        {
            if (at >= tokens.Count || tokens[at].Kind != TokenKind.Symbol || tokens[at].Text != symbol) return false;
            at++;
            return true;
        }
        string? Name() => at < tokens.Count && tokens[at].Kind == TokenKind.Word ? tokens[at++].Text : null;

        WqlCondition? Any()
        {
            if (All() is not { } first) return null;
            List<WqlCondition> parts = [first];
            while (Word("OR"))
            {
                if (All() is not { } next) return null;
                parts.Add(next);
            }
            return parts.Count == 1 ? first : new WqlCondition(WqlConditionKind.Any, parts);
        }
        WqlCondition? All()
        {
            if (One() is not { } first) return null;
            List<WqlCondition> parts = [first];
            while (Word("AND"))
            {
                if (One() is not { } next) return null;
                parts.Add(next);
            }
            return parts.Count == 1 ? first : new WqlCondition(WqlConditionKind.All, parts);
        }
        WqlCondition? One()
        {
            if (Word("NOT")) return One() is { } inner ? new WqlCondition(WqlConditionKind.Not, [inner]) : null;
            if (Symbol("("))
                return Any() is { } group && Symbol(")") ? group : null;
            if (Name() is not { } property) return null;
            if (Word("IS"))
            {
                var not = Word("NOT");
                return Word("NULL") ? new WqlCondition(property, not ? "<>" : "=", null) : null;
            }
            string op;
            if (Word("LIKE")) op = "LIKE";
            else if (at < tokens.Count && tokens[at].Kind == TokenKind.Symbol && tokens[at].Text is "=" or "<>" or "!=" or "<" or ">" or "<=" or ">=")
                op = tokens[at++].Text is var s && s == "!=" ? "<>" : s;
            else return null;
            if (at >= tokens.Count) return null;
            var value = tokens[at++];
            return value.Kind switch
            {
                TokenKind.Text => new WqlCondition(property, op, value.Text),
                TokenKind.Word when value.Text.Equals("TRUE", StringComparison.OrdinalIgnoreCase) => new WqlCondition(property, op, true),
                TokenKind.Word when value.Text.Equals("FALSE", StringComparison.OrdinalIgnoreCase) => new WqlCondition(property, op, false),
                TokenKind.Word when value.Text.Equals("NULL", StringComparison.OrdinalIgnoreCase) => new WqlCondition(property, op, null),
                TokenKind.Word when decimal.TryParse(value.Text, NumberStyles.Number, CultureInfo.InvariantCulture, out var n) => new WqlCondition(property, op, n),
                _ => null,
            };
        }

        if (!Word("SELECT")) return null;
        List<string> properties = [];
        if (!Symbol("*"))
        {
            do
            {
                if (Name() is not { } property) return null;
                properties.Add(property);
            }
            while (Symbol(","));
        }
        if (!Word("FROM") || Name() is not { } className) return null;
        WqlCondition? where = null;
        if (Word("WHERE") && (where = Any()) is null) return null;
        return at == tokens.Count ? new WqlQuery(className, properties, where) : null;
    }

    private enum TokenKind { Word, Text, Symbol }

    private readonly record struct Token(TokenKind Kind, string Text);

    private static List<Token>? Tokenize(string wql)
    {
        List<Token> tokens = [];
        for (var i = 0; i < wql.Length;)
        {
            var c = wql[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c is '\'' or '"')
            {
                var text = new StringBuilder();
                var closed = false;
                for (i++; i < wql.Length && !closed; i++)
                {
                    if (wql[i] == '\\' && i + 1 < wql.Length) text.Append(wql[++i]);
                    else if (wql[i] == c) closed = true;
                    else text.Append(wql[i]);
                }
                if (!closed) return null;
                tokens.Add(new(TokenKind.Text, text.ToString()));
                continue;
            }
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '-')
            {
                var start = i++;
                while (i < wql.Length && (char.IsAsciiLetterOrDigit(wql[i]) || wql[i] is '_' or '.')) i++;
                tokens.Add(new(TokenKind.Word, wql[start..i]));
                continue;
            }
            var two = i + 1 < wql.Length ? wql.Substring(i, 2) : "";
            if (two is "<>" or "!=" or "<=" or ">=") { tokens.Add(new(TokenKind.Symbol, two)); i += 2; continue; }
            if (c is '=' or '<' or '>' or '(' or ')' or ',' or '*') { tokens.Add(new(TokenKind.Symbol, c.ToString())); i++; continue; }
            return null;
        }
        return tokens;
    }
}

public enum WqlConditionKind { Compare, All, Any, Not }

/// <summary>A WHERE clause: one comparison, or several joined with AND, OR or NOT.</summary>
public sealed class WqlCondition
{
    internal WqlCondition(string property, string op, object? value)
    {
        Property = property;
        Operator = op;
        Value = value;
    }

    internal WqlCondition(WqlConditionKind kind, IReadOnlyList<WqlCondition> parts)
    {
        Kind = kind;
        Parts = parts;
    }

    public WqlConditionKind Kind { get; } = WqlConditionKind.Compare;
    public IReadOnlyList<WqlCondition> Parts { get; } = [];
    public string Property { get; } = "";
    /// <summary><c>=</c>, <c>&lt;&gt;</c>, <c>&lt;</c>, <c>&gt;</c>, <c>&lt;=</c>, <c>&gt;=</c> or <c>LIKE</c>.</summary>
    public string Operator { get; } = "";
    /// <summary>A string, a decimal, a bool, or null.</summary>
    public object? Value { get; }

    public IEnumerable<WqlCondition> Leaves => Kind == WqlConditionKind.Compare ? [this] : Parts.SelectMany(p => p.Leaves);

    /// <summary>True when no row can match without <paramref name="test"/> holding for one of its comparisons.</summary>
    public bool Requires(Func<WqlCondition, bool> test) => Kind switch
    {
        WqlConditionKind.Compare => test(this),
        WqlConditionKind.All => Parts.Any(p => p.Requires(test)),
        WqlConditionKind.Any => Parts.All(p => p.Requires(test)),
        _ => false,
    };

    public bool Matches(WmiRow row) => Kind switch
    {
        WqlConditionKind.All => Parts.All(p => p.Matches(row)),
        WqlConditionKind.Any => Parts.Any(p => p.Matches(row)),
        WqlConditionKind.Not => !Parts[0].Matches(row),
        _ => Compare(row),
    };

    private bool Compare(WmiRow row)
    {
        var has = row.Has(Property);
        if (Value is null) return Operator switch { "=" => !has, "<>" => has, _ => false };
        // As in WMI, a property without a value matches no comparison.
        if (!has) return false;
        switch (Value)
        {
            case bool wanted:
                var flag = row.Bool(Property) ?? (row.Long(Property) is { } l ? l != 0 : null);
                return flag is { } f && Operator switch { "=" => f == wanted, "<>" => f != wanted, _ => false };
            case decimal number:
                return row.Values[Property] is var v
                    && (v.ValueKind == JsonValueKind.Number ? v.TryGetDecimal(out var actual)
                        : decimal.TryParse(row.Str(Property), NumberStyles.Number, CultureInfo.InvariantCulture, out actual))
                    && Ordered(actual.CompareTo(number));
            case string text:
                return Operator == "LIKE"
                    ? Like(row.Str(Property), text)
                    : Ordered(string.Compare(row.Str(Property), text, StringComparison.OrdinalIgnoreCase));
            default:
                return false;
        }
    }

    private bool Ordered(int order) => Operator switch
    {
        "=" => order == 0,
        "<>" => order != 0,
        "<" => order < 0,
        ">" => order > 0,
        "<=" => order <= 0,
        ">=" => order >= 0,
        _ => false,
    };

    /// <summary>LIKE, ignoring case: <c>%</c> is any text, <c>_</c> one character.</summary>
    internal static bool Like(string text, string pattern)
    {
        int t = 0, p = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '%') { star = p++; mark = t; }
            else if (p < pattern.Length && (pattern[p] == '_' || char.ToUpperInvariant(pattern[p]) == char.ToUpperInvariant(text[t]))) { p++; t++; }
            else if (star >= 0) { p = star + 1; t = ++mark; }
            else return false;
        }
        while (p < pattern.Length && pattern[p] == '%') p++;
        return p == pattern.Length;
    }
}
