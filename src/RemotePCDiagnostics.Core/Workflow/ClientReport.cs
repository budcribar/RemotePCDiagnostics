using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// The report the tech hands to the client: one self-contained HTML page (prints to PDF from any browser), in plain language:
/// formatted shop/PC details header, before/after comparison, and a sortable table of improvements applied with reversibility status.
/// </summary>
public static partial class ClientReport
{
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    [GeneratedRegex(@"\s*\(can't be undone\)", RegexOptions.IgnoreCase)]
    private static partial Regex RedundantCantBeUndone();

    [GeneratedRegex(@"\b([A-Za-z0-9]+)\s+\1\b", RegexOptions.IgnoreCase)]
    private static partial Regex DuplicateWord();

    public static string Build(WorkflowState s, BenchmarkRun? before, BenchmarkRun? after, BenchmarkComparison cmp, DateTimeOffset generated, ShopBranding? branding = null)
    {
        var brand = (branding ?? s.Branding)?.Normalized();
        var applied = s.Outcomes.Where(o => o.Success && !o.Skipped).ToList();
        var fixById = s.Fixes.GroupBy(f => f.Id).ToDictionary(g => g.Key, g => g.First());
        var reportTitle = Localization.CoreText.L("Report.Title");
        var pageTitle = brand?.ShopName is { Length: > 0 } sn ? $"{sn} – {reportTitle} – {s.Machine}" : $"{reportTitle} – {s.Machine}";
        var (computerText, hardwareText) = FormatComputerDetails(s.Machine, s.HardwareSummary);
        var techDisplay = ResolveTechnician(brand?.TechnicianName, s.Actor);

        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"").Append(E(Localization.SupportedLanguages.CurrentCode)).Append("\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .Append("<title>").Append(E(pageTitle)).Append("</title><style>")
          .Append("body{font-family:Segoe UI,\"Yu Gothic UI\",Meiryo,system-ui,sans-serif;color:#1f2937;max-width:920px;margin:32px auto;padding:0 20px;line-height:1.5}")
          .Append("h1{font-size:26px;margin:0 0 12px;color:#111827}h2{font-size:18px;margin:28px 0 10px;border-bottom:1px solid #e5e7eb;padding-bottom:6px;color:#111827}")
          .Append(".meta{color:#6b7280;font-size:13px}")
          .Append(".shop-header{display:flex;align-items:center;gap:16px;padding-bottom:14px;margin-bottom:18px;border-bottom:2px solid #e5e7eb}")
          .Append(".shop-logo{max-height:56px;max-width:180px;object-fit:contain;border-radius:6px}.shop-name{font-size:20px;font-weight:700;color:#111827}")
          .Append(".details-card{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px 20px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:14px 18px;margin:0 0 20px}")
          .Append(".detail-item{min-width:0}.detail-label{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:#64748b;margin-bottom:2px}.detail-value{font-size:14px;font-weight:500;color:#111827;word-break:break-word}")
          .Append(".hero{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:12px;padding:16px 20px;margin:20px 0}")
          .Append(".hero.same{background:#f3f4f6;border-color:#e5e7eb}.hero.worse{background:#fff7ed;border-color:#fed7aa}.hero strong{font-size:22px;display:block;margin-bottom:2px}")
          .Append(".tech-notes{background:#f8fafc;border:1px solid #cbd5e1;border-left:4px solid #2563eb;border-radius:8px;padding:12px 16px;margin:16px 0;white-space:pre-line}")
          .Append(".warranty{background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:12px 16px;margin:24px 0 8px;font-size:14px}")
          .Append("table{border-collapse:collapse;width:100%;font-size:14px;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden}")
          .Append("th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #e5e7eb;vertical-align:top}")
          .Append("tr:last-child td{border-bottom:none}")
          .Append("thead th{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.03em;color:#4b5563;background:#f9fafb}")
          .Append("th.sortable{cursor:pointer;user-select:none;white-space:nowrap}th.sortable:hover{background:#f3f4f6;color:#111827}")
          .Append("th.sortable .sort-ind{display:inline-block;margin-left:5px;font-size:11px;color:#9ca3af}th.sortable[aria-sort=\"ascending\"] .sort-ind,th.sortable[aria-sort=\"descending\"] .sort-ind{color:#2563eb}")
          .Append("tbody tr:nth-child(even){background:#fcfcfd}")
          .Append(".better{color:#047857;font-weight:600}.worse{color:#b45309;font-weight:600}.same{color:#6b7280}")
          .Append("ul{padding-left:20px}li{margin:3px 0}.note{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:8px 12px;margin:8px 0;font-size:14px}")
          .Append(".alert{background:#fef2f2;border:2px solid #dc2626;color:#7f1d1d;border-radius:8px;padding:12px 16px;margin:12px 0}")
          .Append(".change-sublist{margin:4px 0 0;padding-left:18px;font-size:13px;color:#4b5563}.change-sublist li{margin:2px 0}")
          // Colour + label for each change (never colour alone): green undoable, blue reinstallable, red permanent, gray nothing to undo / undone.
          .Append(".tag{display:inline-block;font-size:12px;font-weight:600;line-height:1.5;border-radius:999px;padding:1px 9px;border:1px solid;white-space:nowrap}")
          .Append(".tag-undo{color:#065f46;background:#d1fae5;border-color:#34d399}.tag-reinstall{color:#1e3a8a;background:#dbeafe;border-color:#60a5fa}")
          .Append(".tag-perm{color:#991b1b;background:#fee2e2;border-color:#f87171}.tag-none{color:#374151;background:#f3f4f6;border-color:#9ca3af}")
          .Append(".footnote{font-size:13px;color:#4b5563;margin:10px 0 0}")
          .Append("@media print{body{margin:0}.hero,.details-card,.tech-notes,.warranty{break-inside:avoid}.tag{-webkit-print-color-adjust:exact;print-color-adjust:exact}th.sortable .sort-ind{display:none}}</style></head><body>");

        if (brand?.HasHeader == true)
        {
            sb.Append("<header class=\"shop-header\" data-testid=\"report-shop-header\">");
            if (brand.SafeLogoDataUri is { } logo)
                sb.Append("<img class=\"shop-logo\" data-testid=\"report-shop-logo\" src=\"").Append(E(logo)).Append("\" alt=\"").Append(E(brand.ShopName ?? "Shop logo")).Append("\">");
            sb.Append("<div>");
            if (brand.ShopName is { Length: > 0 } shop)
                sb.Append("<div class=\"shop-name\" data-testid=\"report-shop-name\">").Append(E(shop)).Append("</div>");
            var contacts = HardwareQaCertificate.BuildContactParts(brand);
            if (contacts.Count > 0)
                sb.Append("<div class=\"meta\" data-testid=\"report-shop-contact\">").Append(string.Join(" · ", contacts)).Append("</div>");
            sb.Append("</div></header>");
        }

        // 1. Formatted details header
        sb.Append("<h1>").Append(E(reportTitle)).Append("</h1>");
        sb.Append("<section class=\"details-card\" data-testid=\"report-details-header\">");
        if (!string.IsNullOrWhiteSpace(computerText))
            DetailCell("Computer", computerText);
        if (!string.IsNullOrWhiteSpace(hardwareText))
            DetailCell("Hardware", hardwareText);
        DetailCell("Date", generated.ToString("dddd, MMMM d, yyyy h:mm tt", System.Globalization.CultureInfo.InvariantCulture));
        if (!string.IsNullOrWhiteSpace(techDisplay))
            DetailCell("Serviced by", techDisplay, "report-technician");
        sb.Append("</section>");

        // 2. Headline — focus only on what was accomplished
        var stopped = s.Stage is WorkflowStage.Cancelled or WorkflowStage.Failed;
        var heroKind = stopped ? " worse" : cmp.OverallPercent switch { >= 2 => "", <= -2 => " worse", _ => " same" };
        var headline = s.Stage switch
        {
            WorkflowStage.Cancelled => Localization.CoreText.L("Report.HeadlineStopped"),
            WorkflowStage.Failed => Localization.CoreText.L("Report.HeadlineFailed"),
            _ => before is not null && after is not null ? cmp.OverallText : Localization.CoreText.L("Report.HeadlineCompleted"),
        };
        sb.Append("<div class=\"hero").Append(heroKind).Append("\"><strong>").Append(E(headline)).Append("</strong>")
          .Append(applied.Count).Append(" improvement").Append(applied.Count == 1 ? "" : "s").Append(" applied.");
        if (before is not null && after is not null) sb.Append(" Measured before and after, each time right after a fresh restart.");
        if (s.Stage == WorkflowStage.Failed && s.Error is { Length: > 0 } err) sb.Append("<div>").Append(E(err)).Append("</div>");
        sb.Append("</div>");

        if (brand?.TechnicianNotes is { Length: > 0 } techNotes)
            sb.Append("<div class=\"tech-notes\" data-testid=\"report-tech-notes\"><strong>").Append(E(Localization.CoreText.L("Report.TechnicianNotes"))).Append("</strong><div>").Append(E(techNotes)).Append("</div></div>");

        // Safety alert only if a scheduled task was genuinely left behind.
        if (s.ResumeTaskRemoved == false)
            sb.Append("<div class=\"alert\"><strong>A scheduled task was left behind.</strong> The Task Scheduler task \"").Append(E(WorkflowService.ResumeTaskName))
              .Append("\" couldn't be removed; it starts Remote PC Diagnostics each time you sign in. Delete it in Task Scheduler (Task Scheduler Library).</div>");

        // Benchmarks
        sb.Append("<h2>Before and after</h2>");
        if (before is not null && after is not null)
        {
            sb.Append("<table><thead><tr><th>What we measured</th><th>Before</th><th>After</th><th>Result</th></tr></thead><tbody>");
            foreach (var d in cmp.Deltas)
            {
                var cls = d.Verdict switch
                {
                    BenchmarkVerdict.Better => "better",
                    BenchmarkVerdict.Worse => "worse",
                    _ => "same",
                };
                var text = d.ChangeSummary;
                sb.Append("<tr><td><strong>").Append(E(d.Info.Title)).Append("</strong><div class=\"meta\">").Append(E(d.Info.ClientMeaning)).Append("</div></td><td>")
                  .Append(d.Before is { } b ? E(d.Info.Show(b)) : "—").Append("</td><td>").Append(d.After is { } v ? E(d.Info.Show(v)) : "—")
                  .Append("</td><td class=\"").Append(cls).Append("\">").Append(E(text)).Append(d.Note is { } n ? $"<div class=\"meta\">{E(n)}</div>" : "").Append("</td></tr>");
            }
            sb.Append("</tbody></table><p class=\"meta\">Results use the median of the available runs. Changes within the full run-to-run range need confirmation and count as neutral in the overall score.</p>");
            foreach (var w in cmp.Warnings) sb.Append("<div class=\"note\">").Append(E(w)).Append("</div>");
        }
        else
        {
            sb.Append("<p>").Append(E(before is null
                ? stopped ? "No measurements were taken: the service stopped before the before measurement." : "The before measurement couldn't be taken, so there's nothing to compare."
                : stopped ? "Only the before measurement was taken: the service stopped before the after measurement, so there's nothing to compare." : "The after measurement couldn't be taken, so there's nothing to compare."))
              .Append("</p>");
        }

        // 5 & 7 (Option B). Sortable Improvements Applied table with Reversibility column
        sb.Append("<h2>Improvements applied</h2>");
        var hasUndoable = false;
        var hasReinstallable = false;
        var hasPermanent = false;
        if (applied.Count == 0)
        {
            sb.Append("<p>No changes were needed.</p>");
        }
        else
        {
            sb.Append("<table class=\"fixes-table\" data-testid=\"report-fixes-table\" data-sortable=\"true\">")
              .Append("<thead><tr>")
              .Append("<th class=\"sortable\" data-sort-col=\"0\" aria-sort=\"none\">Category<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"1\" aria-sort=\"none\">Improvement<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"2\" aria-sort=\"none\">Details<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"3\" aria-sort=\"none\">Reversibility<span class=\"sort-ind\">↕</span></th>")
              .Append("</tr></thead><tbody>");

            foreach (var o in applied)
            {
                fixById.TryGetValue(o.FixId, out var fix);
                var category = string.IsNullOrWhiteSpace(fix?.Area) ? "General" : fix.Area;
                var items = ReportItems.For(s, o);
                var primaryTag = PickRowTag(items, out var primaryReinstall, out var primaryUndone);
                if (primaryTag == ReportTag.Undoable) hasUndoable = true;
                else if (primaryTag == ReportTag.Reinstallable) hasReinstallable = true;
                else if (primaryTag == ReportTag.Permanent) hasPermanent = true;

                var detailsText = CleanDetail(o.Message);
                var sortDetails = detailsText;
                if (o.Changes is { Count: > 0 })
                    sortDetails = string.Join("; ", items.Select(x => CleanDetail(x.Text)));

                sb.Append("<tr id=\"change-").Append(items.FirstOrDefault()?.JournalId?.ToString("N") ?? E(o.FixId)).Append("\">");
                sb.Append("<td>").Append(E(category)).Append("</td>");
                sb.Append("<td><strong>").Append(E(o.Title)).Append("</strong></td>");
                sb.Append("<td data-sort-value=\"").Append(E(sortDetails)).Append("\">");
                if (o.Changes is { Count: > 0 })
                {
                    if (items.Count == 1)
                    {
                        var only = items[0];
                        var onlyText = CleanDetail(only.Text);
                        if (!string.IsNullOrWhiteSpace(detailsText) && !string.Equals(detailsText, onlyText, StringComparison.OrdinalIgnoreCase))
                            sb.Append("<div>").Append(E(detailsText)).Append("</div><div class=\"meta\">").Append(E(onlyText));
                        else
                            sb.Append("<span>").Append(E(onlyText));
                        if (only.Tag == ReportTag.Reinstallable)
                            sb.Append(" <span class=\"meta\">(reinstalls from the Microsoft Store; settings and data aren't restored)</span>");
                        sb.Append(!string.IsNullOrWhiteSpace(detailsText) && !string.Equals(detailsText, onlyText, StringComparison.OrdinalIgnoreCase) ? "</div>" : "</span>");
                    }
                    else
                    {
                        if (!string.IsNullOrWhiteSpace(detailsText))
                            sb.Append("<div>").Append(E(detailsText)).Append("</div>");
                        sb.Append("<ul class=\"change-sublist\">");
                        foreach (var x in items)
                        {
                            sb.Append("<li id=\"change-").Append(x.JournalId?.ToString("N")).Append("\">").Append(E(CleanDetail(x.Text)));
                            if (x.Tag != primaryTag) sb.Append(' ').Append(Tag(x.Tag, x.WasReinstall, x.UndoneUtc));
                            if (x.Tag == ReportTag.Reinstallable)
                                sb.Append(" <span class=\"meta\">(reinstalls from the Microsoft Store; settings and data aren't restored)</span>");
                            sb.Append("</li>");
                        }
                        sb.Append("</ul>");
                    }
                }
                else
                {
                    sb.Append(E(detailsText));
                    if (fix?.Remediation?.Kind == RemediationKind.SetPublicDns && !string.IsNullOrWhiteSpace(fix.Why))
                        sb.Append("<div class=\"meta\">").Append(E(fix.Why)).Append("</div>");
                    var note = UndoOf(o) switch
                    {
                        Changes.UndoSupport.PlaceholdersOnly => "Deleted files can't be recovered.",
                        Changes.UndoSupport.Reinstall when !s.ChangesTracked => "Reinstalls from the Microsoft Store (needs internet); settings and data aren't restored.",
                        _ => null,
                    };
                    if (note is not null) sb.Append("<div class=\"meta\">").Append(E(note)).Append("</div>");
                }
                sb.Append("</td>");
                sb.Append("<td data-sort-value=\"").Append(E(ReportItems.Label(primaryTag, primaryReinstall))).Append("\">")
                  .Append(Tag(primaryTag, primaryReinstall, primaryUndone)).Append("</td>");
                sb.Append("</tr>");
            }
            sb.Append("</tbody></table>");

            var notes = new List<string>();
            if (hasUndoable) notes.Add("Items marked <strong>Can be undone</strong> can be reversed on request.");
            if (hasReinstallable) notes.Add("Items marked <strong>Can be reinstalled</strong> can be reinstalled from the Microsoft Store (original settings and data aren't restored).");
            if (hasPermanent) notes.Add("Items marked <strong>Permanent</strong> (such as deleted caches or installed updates) cannot be reversed.");
            if (notes.Count > 0)
                sb.Append("<p class=\"footnote\">").Append(string.Join(" ", notes)).Append("</p>");
            if (s.EarlierChanges > 0)
                sb.Append("<p class=\"meta\">\"Undo all changes\" also puts back ").Append(s.EarlierChanges).Append(" earlier change").Append(s.EarlierChanges == 1 ? "" : "s")
                  .Append(" this app made on this PC before this service.</p>");
            if (stopped)
                sb.Append("<p class=\"meta\">Fixes applied before the service stopped stay in place until they're undone.</p>");
        }

        // Windows repair (DISM / SFC): one finding each, plus the re-scan after the restart.
        if (s.RepairFindings.Count > 0)
        {
            sb.Append("<h2>Windows repair</h2>");
            if (s.RepairRebootPending) sb.Append("<p class=\"meta\">Windows asked for a restart to finish the repair; the service's restart after the fixes did that.</p>");
            foreach (var f in s.RepairFindings)
            {
                var lvl = f.Level switch { DiagnosticStatus.Ok => "OK", DiagnosticStatus.Warning => "Warning", _ => "Error" };
                sb.Append("<h3 data-finding=\"").Append(E(f.Id)).Append("\">").Append(E(f.Title)).Append(" — ").Append(lvl).Append("</h3>");
                sb.Append("<p>").Append(E(f.Summary)).Append(f.Evidence.Length > 0 ? " <span class=\"meta\">(" + E(f.Evidence) + ")</span>" : "").Append("</p>");
                if (f.Details.Count > 0)
                {
                    sb.Append("<details><summary>Details</summary><table><thead><tr><th>Detail</th><th>Value</th></tr></thead><tbody>");
                    foreach (var d in f.Details) sb.Append("<tr><td>").Append(E(d.Label)).Append("</td><td><pre>").Append(E(d.Value)).Append("</pre></td></tr>");
                    sb.Append("</tbody></table></details>");
                }
            }
        }

        // Recommendations
        if (s.Recommendations.Count > 0)
        {
            sb.Append("<h2>Recommended next steps</h2><ul>");
            foreach (var r in s.Recommendations) sb.Append("<li>").Append(E(r)).Append("</li>");
            sb.Append("</ul>");
        }

        if (brand?.WarrantyFooter is { Length: > 0 } warranty)
            sb.Append("<div class=\"warranty\" data-testid=\"report-warranty-footer\"><strong>Service warranty &amp; policy:</strong> ").Append(E(warranty)).Append("</div>");

        sb.Append("<p class=\"meta\">").Append(brand?.ShopName is { Length: > 0 } footerShop
            ? $"Prepared by {E(footerShop)} using Remote PC Diagnostics."
            : "Generated by Remote PC Diagnostics.").Append("</p>");

        // Lightweight client-side column sorting for standalone HTML reports (no external dependencies).
        sb.Append("<script>(function(){document.querySelectorAll('table[data-sortable=\"true\"]').forEach(function(t){var ths=t.querySelectorAll('thead th.sortable');ths.forEach(function(th){th.addEventListener('click',function(){var idx=parseInt(th.getAttribute('data-sort-col'),10);var cur=th.getAttribute('aria-sort');var dir=cur==='ascending'?'descending':'ascending';ths.forEach(function(o){o.setAttribute('aria-sort','none');var s=o.querySelector('.sort-ind');if(s)s.textContent='↕';});th.setAttribute('aria-sort',dir);var ind=th.querySelector('.sort-ind');if(ind)ind.textContent=dir==='ascending'?'▲':'▼';var tb=t.tBodies[0];if(!tb)return;var rows=Array.from(tb.rows);rows.sort(function(a,b){var ca=a.cells[idx],cb=b.cells[idx];var va=(ca&&(ca.getAttribute('data-sort-value')||ca.textContent)||'').trim().toLowerCase();var vb=(cb&&(cb.getAttribute('data-sort-value')||cb.textContent)||'').trim().toLowerCase();return dir==='ascending'?va.localeCompare(vb):vb.localeCompare(va);});rows.forEach(function(r){tb.appendChild(r);});});});});})();</script>");
        sb.Append("</body></html>");

        return sb.ToString();

        string T(DateTimeOffset t) => t.ToOffset(generated.Offset).ToString("MMM d, h:mm tt", System.Globalization.CultureInfo.InvariantCulture);

        Changes.UndoSupport UndoOf(FixOutcome o) => fixById.TryGetValue(o.FixId, out var f) ? f.Undo : Changes.UndoSupport.Full;

        string Tag(ReportTag tag, bool wasReinstall = false, DateTimeOffset? when = null) =>
            $"<span class=\"tag tag-{ReportItems.Css(tag)}\" data-tag=\"{tag}\">{E(ReportItems.Label(tag, wasReinstall))}{(when is { } w ? " " + E(T(w)) : "")}</span>";

        void DetailCell(string label, string value, string? testId = null)
        {
            sb.Append("<div class=\"detail-item\"");
            if (testId is not null) sb.Append(" data-testid=\"").Append(E(testId)).Append('"');
            sb.Append("><div class=\"detail-label\">").Append(E(label)).Append("</div><div class=\"detail-value\">").Append(E(value)).Append("</div></div>");
        }
    }

    private static string CleanDetail(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        return RedundantCantBeUndone().Replace(text, "").Trim();
    }

    private static string? ResolveTechnician(string? brandingTech, string? actor)
    {
        if (!string.IsNullOrWhiteSpace(actor))
        {
            var trimmed = actor.Trim();
            if (!string.Equals(trimmed, ServiceActor.Remote, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(trimmed, ServiceActor.Local, StringComparison.OrdinalIgnoreCase))
                return trimmed;
        }
        return !string.IsNullOrWhiteSpace(brandingTech) ? brandingTech.Trim() : null;
    }

    private static (string Computer, string Hardware) FormatComputerDetails(string? machine, string? hardwareSummary)
    {
        var m = (machine ?? "").Trim();
        var hw = (hardwareSummary ?? "").Trim();
        if (hw.Length == 0) return (m, "");

        var parts = hw.Split('·', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
        var computer = m;
        if (parts.Count > 0)
        {
            var first = DuplicateWord().Replace(parts[0], "$1");
            if (m.Length > 0 && first.StartsWith(m, StringComparison.OrdinalIgnoreCase))
            {
                computer = first;
                parts.RemoveAt(0);
            }
            else if (m.Length == 0)
            {
                computer = first;
                parts.RemoveAt(0);
            }
        }
        var rest = string.Join(" · ", parts.Select(p => DuplicateWord().Replace(p, "$1")));
        return (computer, rest);
    }

    private static ReportTag PickRowTag(IReadOnlyList<ReportItem> items, out bool wasReinstall, out DateTimeOffset? undoneUtc)
    {
        wasReinstall = false;
        undoneUtc = null;
        if (items.Count == 0) return ReportTag.NothingToUndo;
        // If all items share the same tag, use it; otherwise prefer Undoable > Reinstallable > Permanent > Undone > NothingToUndo.
        var first = items[0];
        if (items.All(i => i.Tag == first.Tag))
        {
            wasReinstall = first.WasReinstall;
            undoneUtc = first.UndoneUtc;
            return first.Tag;
        }
        foreach (var candidate in new[] { ReportTag.Undoable, ReportTag.Reinstallable, ReportTag.Permanent, ReportTag.Undone })
        {
            var match = items.FirstOrDefault(i => i.Tag == candidate);
            if (match is not null)
            {
                wasReinstall = match.WasReinstall;
                undoneUtc = match.UndoneUtc;
                return match.Tag;
            }
        }
        return first.Tag;
    }
}
