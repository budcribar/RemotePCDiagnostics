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

    public static string Build(WorkflowState s, BenchmarkRun? before, BenchmarkRun? after, BenchmarkComparison cmp, DateTimeOffset generated, ShopBranding? branding = null,
        bool simulated = false)
    {
        var brand = (branding ?? s.Branding)?.Normalized();
        // A service without the benchmark says nothing about speed, also when the Benchmark page has an earlier run.
        var measures = s.Service?.Benchmark != false;
        if (!measures) before = after = null;
        // Nothing to fix: measured once, in the first check.
        var measuredOnce = before is not null && after is null && s.Service is not null && s.Stage == WorkflowStage.Done && s.Approved.Count == 0;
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
                sb.Append("<img class=\"shop-logo\" data-testid=\"report-shop-logo\" src=\"").Append(E(logo)).Append("\" alt=\"").Append(E(brand.ShopName ?? Localization.CoreText.L("Report.ShopLogoAlt"))).Append("\">");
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
        if (simulated)
            sb.Append(SimulatedStamp.Html("report-simulated-stamp"));
        sb.Append("<section class=\"details-card\" data-testid=\"report-details-header\">");
        if (!string.IsNullOrWhiteSpace(computerText))
            DetailCell(Localization.CoreText.L("Report.DetailComputer"), computerText);
        if (!string.IsNullOrWhiteSpace(hardwareText))
            DetailCell(Localization.CoreText.L("Report.DetailHardware"), hardwareText);
        DetailCell(Localization.CoreText.L("Report.DetailDate"), generated.ToString("f", Localization.SupportedLanguages.ActiveCulture));
        if (!string.IsNullOrWhiteSpace(techDisplay))
            DetailCell(Localization.CoreText.L("Report.DetailServicedBy"), techDisplay, "report-technician");
        sb.Append("</section>");

        // 2. Headline — focus only on what was accomplished
        var stopped = s.Stage is WorkflowStage.Cancelled or WorkflowStage.Failed;
        var heroKind = stopped ? " worse" : before is null || after is null ? " same" : cmp.OverallPercent switch { >= 2 => "", <= -2 => " worse", _ => " same" };
        var headline = s.Stage switch
        {
            WorkflowStage.Cancelled => Localization.CoreText.L("Report.HeadlineStopped"),
            WorkflowStage.Failed => Localization.CoreText.L("Report.HeadlineFailed"),
            _ => before is not null && after is not null ? cmp.OverallText : Localization.CoreText.L("Report.HeadlineCompleted"),
        };
        var appliedCountText = applied.Count == 1
            ? Localization.CoreText.L("Report.ImprovementsAppliedOne")
            : Localization.CoreText.L("Report.ImprovementsAppliedMany", applied.Count);
        sb.Append("<div class=\"hero").Append(heroKind).Append("\"><strong>").Append(E(headline)).Append("</strong>")
          .Append(E(appliedCountText));
        if (before is not null && after is not null) sb.Append(' ').Append(E(Localization.CoreText.L("Report.MeasuredBeforeAfter")));
        if (s.Stage == WorkflowStage.Failed && s.Error is { Length: > 0 } err) sb.Append("<div>").Append(E(err)).Append("</div>");
        sb.Append("</div>");

        if (brand?.TechnicianNotes is { Length: > 0 } techNotes)
            sb.Append("<div class=\"tech-notes\" data-testid=\"report-tech-notes\"><strong>").Append(E(Localization.CoreText.L("Report.TechnicianNotes"))).Append("</strong><div>").Append(E(techNotes)).Append("</div></div>");

        // Safety alert only if a scheduled task was genuinely left behind.
        if (s.ResumeTaskRemoved == false)
            sb.Append("<div class=\"alert\"><strong>").Append(E(Localization.CoreText.L("Report.ScheduledTaskLeftTitle"))).Append("</strong> ")
              .Append(E(Localization.CoreText.L("Report.ScheduledTaskLeftBody", WorkflowService.ResumeTaskName))).Append("</div>");

        // Benchmarks
        if (measures) sb.Append("<h2>").Append(E(Localization.CoreText.L(measuredOnce ? "Cert.Speed" : "Report.SectionBeforeAfter"))).Append("</h2>");
        if (before is not null && after is not null)
        {
            sb.Append("<table><thead><tr><th>").Append(E(Localization.CoreText.L("Report.ColMeasured")))
              .Append("</th><th>").Append(E(Localization.CoreText.L("Report.ColBefore")))
              .Append("</th><th>").Append(E(Localization.CoreText.L("Report.ColAfter")))
              .Append("</th><th>").Append(E(Localization.CoreText.L("Report.ColResult"))).Append("</th></tr></thead><tbody>");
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
            sb.Append("</tbody></table><p class=\"meta\">").Append(E(Localization.CoreText.L("Report.MedianFootnote"))).Append("</p>");
            foreach (var w in cmp.Warnings) sb.Append("<div class=\"note\">").Append(E(w)).Append("</div>");
        }
        else if (measuredOnce)
        {
            sb.Append("<table data-testid=\"report-speed-once\"><thead><tr><th>").Append(E(Localization.CoreText.L("Report.ColMeasured")))
              .Append("</th><th>").Append(E(Localization.CoreText.L("Report.ColResult"))).Append("</th></tr></thead><tbody>");
            foreach (var m in before!.Measurements)
            {
                var info = Benchmarks.Benchmarks.Info(m.Kind);
                sb.Append("<tr><td><strong>").Append(E(info.Title)).Append("</strong><div class=\"meta\">").Append(E(info.ClientMeaning)).Append("</div></td><td>")
                  .Append(E(m.Median is { } value ? info.Show(value) : m.Note ?? "—")).Append("</td></tr>");
            }
            sb.Append("</tbody></table>");
        }
        else if (measures)
        {
            sb.Append("<p>").Append(E(before is null
                ? stopped ? Localization.CoreText.L("Report.NoMeasureStoppedBefore") : Localization.CoreText.L("Report.NoMeasureBeforeFailed")
                : stopped ? Localization.CoreText.L("Report.NoMeasureStoppedAfter") : Localization.CoreText.L("Report.NoMeasureAfterFailed")))
              .Append("</p>");
        }

        // 5 & 7 (Option B). Sortable Improvements Applied table with Reversibility column. Left out when every fix that was tried failed:
        // "No changes were needed" would be wrong.
        var allFailed = applied.Count == 0 && s.Outcomes.Any(o => !o.Success && !o.Skipped);
        if (!allFailed) sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.SectionImprovements"))).Append("</h2>");
        var hasUndoable = false;
        var hasReinstallable = false;
        var hasPermanent = false;
        if (applied.Count == 0)
        {
            if (!allFailed) sb.Append("<p>").Append(E(Localization.CoreText.L("Report.NoChangesNeeded"))).Append("</p>");
        }
        else
        {
            sb.Append("<table class=\"fixes-table\" data-testid=\"report-fixes-table\" data-sortable=\"true\">")
              .Append("<thead><tr>")
              .Append("<th class=\"sortable\" data-sort-col=\"0\" aria-sort=\"none\">").Append(E(Localization.CoreText.L("Report.ColCategory"))).Append("<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"1\" aria-sort=\"none\">").Append(E(Localization.CoreText.L("Report.ColImprovement"))).Append("<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"2\" aria-sort=\"none\">").Append(E(Localization.CoreText.L("Report.ColDetails"))).Append("<span class=\"sort-ind\">↕</span></th>")
              .Append("<th class=\"sortable\" data-sort-col=\"3\" aria-sort=\"none\">").Append(E(Localization.CoreText.L("Report.ColReversibility"))).Append("<span class=\"sort-ind\">↕</span></th>")
              .Append("</tr></thead><tbody>");

            foreach (var o in applied)
            {
                fixById.TryGetValue(o.FixId, out var fix);
                var category = string.IsNullOrWhiteSpace(fix?.Area) ? Localization.CoreText.L("Report.CategoryGeneral") : fix.Area;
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
                            sb.Append(" <span class=\"meta\">").Append(E(Localization.CoreText.L("Report.StoreReinstallInline"))).Append("</span>");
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
                                sb.Append(" <span class=\"meta\">").Append(E(Localization.CoreText.L("Report.StoreReinstallInline"))).Append("</span>");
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
                        Changes.UndoSupport.PlaceholdersOnly => Localization.CoreText.L("Report.DeletedFilesNote"),
                        Changes.UndoSupport.Reinstall when !s.ChangesTracked => Localization.CoreText.L("Report.StoreReinstallNote"),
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
            if (hasUndoable) notes.Add(Localization.CoreText.L("Report.FootnoteUndoable"));
            if (hasReinstallable) notes.Add(Localization.CoreText.L("Report.FootnoteReinstallable"));
            if (hasPermanent) notes.Add(Localization.CoreText.L("Report.FootnotePermanent"));
            if (notes.Count > 0)
                sb.Append("<p class=\"footnote\">").Append(string.Join(" ", notes)).Append("</p>");
            if (s.EarlierChanges > 0)
                sb.Append("<p class=\"meta\">").Append(E(s.EarlierChanges == 1
                    ? Localization.CoreText.L("Report.EarlierChangesOne")
                    : Localization.CoreText.L("Report.EarlierChangesMany", s.EarlierChanges))).Append("</p>");
            if (stopped)
                sb.Append("<p class=\"meta\">").Append(E(Localization.CoreText.L("Report.StoppedStayInPlace"))).Append("</p>");
        }

        // Windows repair (DISM / SFC): one finding each, plus the re-scan after the restart.
        if (s.RepairFindings.Count > 0)
        {
            sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.SectionWindowsRepair"))).Append("</h2>");
            if (s.RepairRebootPending) sb.Append("<p class=\"meta\">").Append(E(Localization.CoreText.L("Report.RepairRebootNote"))).Append("</p>");
            foreach (var f in s.RepairFindings)
            {
                var lvl = f.Level switch
                {
                    DiagnosticStatus.Ok => Localization.CoreText.L("Report.LevelOk"),
                    DiagnosticStatus.Warning => Localization.CoreText.L("Report.LevelWarning"),
                    _ => Localization.CoreText.L("Report.LevelError"),
                };
                sb.Append("<h3 data-finding=\"").Append(E(f.Id)).Append("\">").Append(E(f.Title)).Append(" — ").Append(E(lvl)).Append("</h3>");
                sb.Append("<p>").Append(E(f.Summary)).Append(f.Evidence.Length > 0 ? " <span class=\"meta\">(" + E(f.Evidence) + ")</span>" : "").Append("</p>");
                if (f.Details.Count > 0)
                {
                    sb.Append("<details><summary>").Append(E(Localization.CoreText.L("Report.ColDetails")))
                      .Append("</summary><table><thead><tr><th>").Append(E(Localization.CoreText.L("Report.ColDetail")))
                      .Append("</th><th>").Append(E(Localization.CoreText.L("Report.ColValue"))).Append("</th></tr></thead><tbody>");
                    foreach (var d in f.Details) sb.Append("<tr><td>").Append(E(d.Label)).Append("</td><td><pre>").Append(E(d.Value)).Append("</pre></td></tr>");
                    sb.Append("</tbody></table></details>");
                }
            }
        }

        // Recommendations
        if (s.Recommendations.Count > 0)
        {
            sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.SectionRecommendations"))).Append("</h2><ul>");
            foreach (var r in s.Recommendations) sb.Append("<li>").Append(E(r)).Append("</li>");
            sb.Append("</ul>");
        }

        if (brand?.WarrantyFooter is { Length: > 0 } warranty)
            sb.Append("<div class=\"warranty\" data-testid=\"report-warranty-footer\"><strong>").Append(E(Localization.CoreText.L("Report.WarrantyLabel"))).Append("</strong> ").Append(E(warranty)).Append("</div>");

        sb.Append("<p class=\"meta\">").Append(E(brand?.ShopName is { Length: > 0 } footerShop
            ? Localization.CoreText.L("Report.PreparedBy", footerShop)
            : Localization.CoreText.L("Report.GeneratedBy"))).Append("</p>");

        // Lightweight client-side column sorting for standalone HTML reports (no external dependencies).
        sb.Append("<script>(function(){document.querySelectorAll('table[data-sortable=\"true\"]').forEach(function(t){var ths=t.querySelectorAll('thead th.sortable');ths.forEach(function(th){th.addEventListener('click',function(){var idx=parseInt(th.getAttribute('data-sort-col'),10);var cur=th.getAttribute('aria-sort');var dir=cur==='ascending'?'descending':'ascending';ths.forEach(function(o){o.setAttribute('aria-sort','none');var s=o.querySelector('.sort-ind');if(s)s.textContent='↕';});th.setAttribute('aria-sort',dir);var ind=th.querySelector('.sort-ind');if(ind)ind.textContent=dir==='ascending'?'▲':'▼';var tb=t.tBodies[0];if(!tb)return;var rows=Array.from(tb.rows);rows.sort(function(a,b){var ca=a.cells[idx],cb=b.cells[idx];var va=(ca&&(ca.getAttribute('data-sort-value')||ca.textContent)||'').trim().toLowerCase();var vb=(cb&&(cb.getAttribute('data-sort-value')||cb.textContent)||'').trim().toLowerCase();return dir==='ascending'?va.localeCompare(vb):vb.localeCompare(va);});rows.forEach(function(r){tb.appendChild(r);});});});});})();</script>");
        sb.Append("</body></html>");

        return sb.ToString();

        string T(DateTimeOffset t) => t.ToOffset(generated.Offset).ToString("g", Localization.SupportedLanguages.ActiveCulture);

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

    /// <summary>The verdicts of checks this PC has no hardware for. They can come from the Agent, in Windows' language.</summary>
    private static readonly string[] UnavailableCheckKeys =
    [
        "Workflow.SkippedOutsideWorkflow", "Workflow.FixUnavailable", "Sensors.None", "Sensors.NoneQuiet", "Fingerprint.Outcome.NotSupported",
        "Area.ChargerReplug.NotReported", "Area.WifiConnect.NoAdapter", "Core.Audio.VerdictNoDevice", "Core.Cool.NoCpuTempHeadline",
        "Core.Cool.FanControlNotSupported", "Core.GpuMem.NotSupportedNonWin", "Core.GpuMem.NotSupportedWin", "Core.GpuMem.NoneTested",
        "Core.Webcam.NoDevice", "Core.Webcam.IrNotSupported", "Core.Diag.SkippedUnavailable",
        "Summary.CoolingUnavailable", "Summary.DevSetupSkipped", "Summary.DeviceSensorsNone",
    ];

    /// <summary>Returns true for checks that were turned off, skipped, or could not run because the hardware is unsupported/absent on this PC.</summary>
    private static bool IsTurnedOffCheck(WorkflowCheckItem c)
    {
        if (c.Status == DiagnosticStatus.NotRun) return true;
        if (string.IsNullOrWhiteSpace(c.Message)) return false;
        var msg = c.Message.Trim();
        if (msg.Contains("this check is turned off", StringComparison.OrdinalIgnoreCase)
            || msg.StartsWith("Skipped:", StringComparison.OrdinalIgnoreCase)
            || msg.StartsWith("Not supported:", StringComparison.OrdinalIgnoreCase)
            || msg.StartsWith("Not available on this PC", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("No graphics chip could be tested", StringComparison.OrdinalIgnoreCase)
            || msg.Contains("No temperature or fan sensors", StringComparison.OrdinalIgnoreCase))
            return true;

        return Localization.CoreText.SaysAny(msg, UnavailableCheckKeys);
    }

    /// <summary>Verdict code for an intake report: ATTENTION when any active check errored, WARN when any warned, else PASS.</summary>
    public static string IntakeVerdict(IReadOnlyList<WorkflowCheckItem> checks)
    {
        var active = checks.Where(c => !IsTurnedOffCheck(c)).ToList();
        if (active.Any(c => c.Status == DiagnosticStatus.Error)) return "ATTENTION";
        if (active.Any(c => c.Status == DiagnosticStatus.Warning)) return "WARN";
        return "PASS";
    }

    /// <summary>
    /// Shop-branded, print-ready PC Intake &amp; Diagnostic Report HTML generated from the workflow's Review stage
    /// (read-only intake checks + high-level recommended service scope, before any changes are made to the PC).
    /// Turned-off checks are omitted and DIY fix instructions are withheld so the report explains findings and service value.
    /// </summary>
    public static string BuildIntake(WorkflowState s, IReadOnlyList<WorkflowCheckItem> checks, DateTimeOffset generated, ShopBranding? branding = null, bool simulated = false, BenchmarkRun? baselineBenchmark = null)
    {
        var brand = (branding ?? s.Branding)?.Normalized();
        var culture = Localization.SupportedLanguages.ActiveCulture;
        var reportTitle = Localization.CoreText.L("Report.IntakeTitle");
        var pageTitle = brand?.ShopName is { Length: > 0 } sn ? $"{sn} – {reportTitle} – {s.Machine}" : $"{reportTitle} – {s.Machine}";
        var (computerText, hardwareText) = FormatComputerDetails(s.Machine, s.HardwareSummary);
        var techDisplay = ResolveTechnician(brand?.TechnicianName, s.Actor);

        var activeChecks = checks.Where(c => !IsTurnedOffCheck(c)).ToList();
        var passed = activeChecks.Count(c => c.Status == DiagnosticStatus.Ok);
        var warnings = activeChecks.Count(c => c.Status == DiagnosticStatus.Warning);
        var failed = activeChecks.Count(c => c.Status == DiagnosticStatus.Error);
        var total = activeChecks.Count;
        var heroKind = failed > 0 ? " worse" : warnings > 0 ? " same" : "";
        var headline = failed > 0
            ? Localization.CoreText.L("Report.IntakeHeadlineFailed", failed, warnings, total)
            : warnings > 0
                ? Localization.CoreText.L("Report.IntakeHeadlineWarnings", warnings, total)
                : total > 0
                    ? Localization.CoreText.L("Report.IntakeHeadlineAllPassed", total)
                    : Localization.CoreText.L("Report.IntakeHeadlineReady");

        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html lang=\"").Append(E(Localization.SupportedLanguages.CurrentCode)).Append("\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
          .Append("<title>").Append(E(pageTitle)).Append("</title><style>")
          .Append("body{font-family:Segoe UI,\"Yu Gothic UI\",Meiryo,system-ui,sans-serif;color:#1f2937;max-width:920px;margin:20px auto;padding:0 18px;line-height:1.4}")
          .Append("h1{font-size:20px;margin:0;color:#111827;line-height:1.2}h2{font-size:15px;margin:16px 0 6px;border-bottom:1px solid #e5e7eb;padding-bottom:4px;color:#111827}")
          .Append(".meta{color:#6b7280;font-size:12.5px}")
          .Append(".masthead{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:10px 18px;padding-bottom:10px;margin-bottom:10px;border-bottom:2px solid #e5e7eb}")
          .Append(".shop-brand{display:flex;align-items:center;gap:12px;min-width:0}")
          .Append(".shop-logo{max-height:44px;max-width:150px;object-fit:contain;border-radius:6px}.shop-name{font-size:17px;font-weight:700;color:#111827;line-height:1.2}")
          .Append(".title-block{text-align:right;min-width:0}.title-block.left{text-align:left}")
          .Append(".details-bar{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:7px 12px;margin:0 0 10px;font-size:13px}")
          .Append(".details-bar strong{color:#111827}")
          .Append(".hero{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 14px;background:#ecfdf5;border:1px solid #a7f3d0;border-radius:10px;padding:10px 14px;margin:0 0 12px}")
          .Append(".hero.same{background:#fffbeb;border-color:#fde68a}.hero.worse{background:#fef2f2;border-color:#fecaca}.hero strong{font-size:15px}")
          .Append(".summary-pills{display:flex;flex-wrap:wrap;gap:6px}")
          .Append(".tech-notes{background:#f8fafc;border:1px solid #cbd5e1;border-left:4px solid #2563eb;border-radius:8px;padding:8px 12px;margin:10px 0;white-space:pre-line;font-size:13px}")
          .Append(".scope-lead{color:#4b5563;font-size:13px;margin:0 0 8px}")
          .Append(".scope-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:6px;margin-bottom:6px}")
          .Append(".scope-item{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:7px;font-size:13px}")
          .Append(".passed-heading{font-size:12px;font-weight:600;color:#065f46;margin:10px 0 4px}")
          .Append(".passed-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:4px 10px;margin-bottom:4px}")
          .Append(".passed-item{display:flex;align-items:baseline;gap:6px;padding:4px 8px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;font-size:12px;min-width:0}")
          .Append(".passed-item .ok-mark{color:#059669;font-weight:700;flex:0 0 auto}")
          .Append(".passed-item .passed-body{min-width:0;overflow-wrap:anywhere}")
          .Append(".passed-item strong{color:#111827}")
          .Append(".bench-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:6px;margin-bottom:4px}")
          .Append(".bench-item{padding:6px 10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:7px;min-width:0}")
          .Append(".bench-label{font-size:11px;color:#4b5563;line-height:1.25;margin-bottom:2px}")
          .Append(".bench-val{font-size:14px;font-weight:700;color:#111827;line-height:1.2}")
          .Append(".warranty{background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:8px 12px;margin:14px 0 6px;font-size:13px}")
          .Append("table{border-collapse:collapse;width:100%;font-size:13px;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden}")
          .Append("th,td{text-align:left;padding:5px 9px;border-bottom:1px solid #e5e7eb;vertical-align:top}")
          .Append("tr:last-child td{border-bottom:none}")
          .Append("thead th{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.03em;color:#4b5563;background:#f9fafb}")
          .Append("tbody tr:nth-child(even){background:#fcfcfd}")
          .Append(".tag{display:inline-block;font-size:11.5px;font-weight:600;line-height:1.4;border-radius:999px;padding:1px 8px;border:1px solid;white-space:nowrap}")
          .Append(".tag-pass{color:#065f46;background:#d1fae5;border-color:#34d399}")
          .Append(".tag-warn{color:#92400e;background:#fef3c7;border-color:#f59e0b}")
          .Append(".tag-fail{color:#991b1b;background:#fee2e2;border-color:#f87171}")
          .Append(".tag-na{color:#374151;background:#f3f4f6;border-color:#9ca3af}")
          .Append("@page{margin:0.35in 0.4in}")
          .Append("@media print{body{margin:0;padding:0;max-width:none;font-size:10px;line-height:1.22}h1{font-size:14.5px}h2{font-size:11.5px;margin:8px 0 4px;padding-bottom:2px}.meta{font-size:9px}.masthead{padding-bottom:5px;margin-bottom:5px}.shop-logo{max-height:30px}.shop-name{font-size:13.5px}.details-bar{padding:4px 8px;margin:0 0 5px;font-size:9.5px}.hero{padding:5px 9px;margin:0 0 5px}.hero strong{font-size:11.5px}.summary-pills{gap:4px}.tech-notes{padding:5px 8px;margin:5px 0;font-size:9.5px}table{font-size:9.5px}th,td{padding:2px 6px}thead th{font-size:9px}.tag{font-size:9px;padding:0 5px}.passed-heading{font-size:9.5px;margin:6px 0 3px}.passed-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:3px 6px}.passed-item{padding:2px 6px;font-size:9px;border-radius:4px}.bench-grid{grid-template-columns:repeat(4,minmax(0,1fr));gap:4px}.bench-item{padding:3px 6px;border-radius:5px}.bench-label{font-size:8.5px;margin-bottom:1px}.bench-val{font-size:10.5px}.scope-lead{font-size:9.5px;margin:0 0 3px}.scope-grid{grid-template-columns:repeat(3,1fr);gap:3px}.scope-item{padding:2.5px 6px;font-size:9.5px;border-radius:4px}.warranty{padding:4px 8px;margin:6px 0 3px;font-size:9.5px}.hero,.details-bar,.tech-notes,.warranty,.scope-grid,.bench-grid{break-inside:avoid}.tag,.scope-item,.passed-item,.bench-item,.hero,.details-bar{-webkit-print-color-adjust:exact;print-color-adjust:exact}}</style></head><body>");

        sb.Append("<header class=\"masthead\" data-testid=\"intake-report-shop-header\">");
        if (brand?.HasHeader == true)
        {
            sb.Append("<div class=\"shop-brand\">");
            if (brand.SafeLogoDataUri is { } logo)
                sb.Append("<img class=\"shop-logo\" src=\"").Append(E(logo)).Append("\" alt=\"").Append(E(brand.ShopName ?? Localization.CoreText.L("Report.ShopLogoAlt"))).Append("\">");
            sb.Append("<div>");
            if (brand.ShopName is { Length: > 0 } shop)
                sb.Append("<div class=\"shop-name\">").Append(E(shop)).Append("</div>");
            var contacts = HardwareQaCertificate.BuildContactParts(brand);
            if (contacts.Count > 0)
                sb.Append("<div class=\"meta\">").Append(string.Join(" · ", contacts)).Append("</div>");
            sb.Append("</div></div>");
        }
        sb.Append("<div class=\"title-block").Append(brand?.HasHeader == true ? "" : " left").Append("\">")
          .Append("<h1>").Append(E(reportTitle)).Append("</h1>")
          .Append("<div class=\"meta\">").Append(E(generated.ToString("g", culture)));
        if (!string.IsNullOrWhiteSpace(techDisplay))
            sb.Append(" · ").Append(E(Localization.CoreText.L("Report.DetailServicedBy"))).Append(": <span>").Append(E(techDisplay)).Append("</span>");
        sb.Append(" · ").Append(E(Localization.CoreText.L("Report.IntakeScopeValue"))).Append("</div></div></header>");

        if (simulated)
            sb.Append(SimulatedStamp.Html("intake-report-simulated-stamp"));

        if (!string.IsNullOrWhiteSpace(computerText) || !string.IsNullOrWhiteSpace(hardwareText))
        {
            sb.Append("<section class=\"details-bar\" data-testid=\"intake-report-details\">");
            if (!string.IsNullOrWhiteSpace(computerText))
                sb.Append("<strong>").Append(E(computerText)).Append("</strong>");
            if (!string.IsNullOrWhiteSpace(hardwareText))
                sb.Append("<span class=\"meta\">").Append(E(hardwareText)).Append("</span>");
            sb.Append("</section>");
        }

        sb.Append("<div class=\"hero").Append(heroKind).Append("\" data-testid=\"intake-report-hero\"><strong>").Append(E(headline)).Append("</strong>")
          .Append("<div class=\"summary-pills\">")
          .Append("<span class=\"tag tag-pass\">").Append(E(Localization.CoreText.L("Report.IntakePillPassed", passed))).Append("</span>")
          .Append("<span class=\"tag tag-warn\">").Append(E(Localization.CoreText.L("Report.IntakePillWarnings", warnings))).Append("</span>")
          .Append("<span class=\"tag tag-fail\">").Append(E(Localization.CoreText.L("Report.IntakePillIssues", failed))).Append("</span>");
        if (s.Fixes.Count > 0)
            sb.Append("<span class=\"tag tag-na\">").Append(E(Localization.CoreText.L("Report.IntakePillServiceItems", s.Fixes.Count))).Append("</span>");
        sb.Append("</div></div>");

        if (brand?.TechnicianNotes is { Length: > 0 } techNotes)
            sb.Append("<div class=\"tech-notes\"><strong>").Append(E(Localization.CoreText.L("Report.TechnicianNotes"))).Append("</strong><div>").Append(E(techNotes)).Append("</div></div>");

        // Section 1: Active intake checks & results (turned-off and hardware-unavailable checks omitted).
        // Issues & warnings get full detail rows; passing checks are condensed into a compact 2-column grid.
        sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.IntakeSectionChecks"))).Append("</h2>");
        if (activeChecks.Count > 0)
        {
            var attentionChecks = activeChecks
                .Where(c => c.Status is DiagnosticStatus.Error or DiagnosticStatus.Warning)
                .OrderBy(c => c.Status == DiagnosticStatus.Error ? 0 : 1)
                .ToList();
            var passedChecks = activeChecks
                .Where(c => c.Status == DiagnosticStatus.Ok)
                .ToList();

            if (attentionChecks.Count > 0)
            {
                sb.Append("<table data-testid=\"intake-checks-table\"><thead><tr><th>")
                  .Append(E(Localization.CoreText.L("Report.IntakeColCheck"))).Append("</th><th>")
                  .Append(E(Localization.CoreText.L("Report.IntakeColStatus"))).Append("</th><th>")
                  .Append(E(Localization.CoreText.L("Report.IntakeColResult"))).Append("</th></tr></thead><tbody>");
                foreach (var c in attentionChecks)
                {
                    var (cls, statusText) = c.Status == DiagnosticStatus.Error
                        ? ("tag-fail", Localization.CoreText.L("Status.Fail"))
                        : ("tag-warn", Localization.CoreText.L("Status.Warning"));
                    var checkName = Localization.CoreText.ModuleName(c.Id, c.Title);
                    sb.Append("<tr><td><strong>").Append(E(checkName)).Append("</strong></td><td><span class=\"tag ").Append(cls).Append("\">").Append(E(statusText))
                      .Append("</span></td><td>").Append(E(c.Message)).Append("</td></tr>");
                }
                sb.Append("</tbody></table>");
            }

            if (passedChecks.Count > 0)
            {
                sb.Append("<div class=\"passed-heading\">✓ ").Append(E(Localization.CoreText.L("Report.IntakePillPassed", passedChecks.Count))).Append("</div>");
                sb.Append("<div class=\"passed-grid\" data-testid=\"intake-passed-grid\">");
                foreach (var c in passedChecks)
                {
                    var checkName = Localization.CoreText.ModuleName(c.Id, c.Title);
                    sb.Append("<div class=\"passed-item\"><span class=\"ok-mark\">✓</span><div class=\"passed-body\"><strong>")
                      .Append(E(checkName)).Append("</strong>");
                    if (!string.IsNullOrWhiteSpace(c.Message))
                        sb.Append(" <span class=\"meta\">· ").Append(E(c.Message)).Append("</span>");
                    sb.Append("</div></div>");
                }
                sb.Append("</div>");
            }
        }
        else
        {
            sb.Append("<p class=\"meta\">").Append(E(Localization.CoreText.L("Report.IntakeNoChecks"))).Append("</p>");
        }

        // Section 2: Compact Performance baseline KPI grid (if benchmark ran during intake)
        if (baselineBenchmark is { Measurements.Count: > 0 })
        {
            var measured = baselineBenchmark.Measurements.Where(m => m.Median is not null).ToList();
            if (measured.Count > 0)
            {
                sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.IntakeSectionBenchmark"))).Append("</h2>");
                sb.Append("<div class=\"bench-grid\" data-testid=\"intake-benchmark-table\">");
                foreach (var m in measured)
                {
                    var info = Core.Benchmarks.Benchmarks.All.FirstOrDefault(b => b.Kind == m.Kind);
                    if (info is null) continue;
                    sb.Append("<div class=\"bench-item\"><div class=\"bench-label\">").Append(E(info.Title))
                      .Append("</div><div class=\"bench-val\">").Append(E(info.Show(m.Median!.Value))).Append("</div></div>");
                }
                sb.Append("</div>");
            }
        }

        // Section 3: High-level Recommended Service Scope grouped by area (no DIY steps/commands)
        if (s.Fixes.Count > 0)
        {
            var areaGroups = s.Fixes
                .GroupBy(f => FixCatalog.LocalizedArea(string.IsNullOrWhiteSpace(f.GroupKey) ? Localization.CoreText.L("Report.CategoryGeneral") : f.GroupKey), StringComparer.OrdinalIgnoreCase)
                .Select(g => (Area: g.Key, Count: g.Count()))
                .OrderByDescending(g => g.Count)
                .ThenBy(g => g.Area, StringComparer.OrdinalIgnoreCase)
                .ToList();

            sb.Append("<h2>").Append(E(Localization.CoreText.L("Report.IntakeSectionServiceScope"))).Append("</h2>");
            sb.Append("<p class=\"scope-lead\">").Append(E(Localization.CoreText.L("Report.IntakeServiceScopeLead"))).Append("</p>");
            sb.Append("<div class=\"scope-grid\" data-testid=\"intake-service-scope\">");
            foreach (var g in areaGroups)
            {
                var countText = g.Count == 1
                    ? Localization.CoreText.L("Report.IntakeItemCountOne")
                    : Localization.CoreText.L("Report.IntakeItemCountMany", g.Count);
                sb.Append("<div class=\"scope-item\"><strong>").Append(E(g.Area)).Append("</strong><span class=\"tag tag-na\">")
                  .Append(E(countText)).Append("</span></div>");
            }
            sb.Append("</div>");
        }

        if (brand?.WarrantyFooter is { Length: > 0 } warranty)
            sb.Append("<div class=\"warranty\" data-testid=\"intake-report-warranty\"><strong>").Append(E(Localization.CoreText.L("Report.WarrantyLabel"))).Append("</strong> ").Append(E(warranty)).Append("</div>");

        sb.Append("<p class=\"meta\">").Append(E(brand?.ShopName is { Length: > 0 } footerShop
            ? Localization.CoreText.L("Report.PreparedBy", footerShop)
            : Localization.CoreText.L("Report.GeneratedBy"))).Append("</p>");

        sb.Append("</body></html>");
        return sb.ToString();
    }

    private static string? ResolveTechnician(string? brandingTech, string? actor)
    {
        static string CleanTech(string s)
        {
            var t = s.Trim();
            const string aiSuffix = " (AI connector)";
            if (t.EndsWith(aiSuffix, StringComparison.OrdinalIgnoreCase))
                t = t[..^aiSuffix.Length].Trim();
            return t;
        }

        if (!string.IsNullOrWhiteSpace(actor))
        {
            var trimmed = CleanTech(actor);
            if (trimmed.Length > 0
                && !string.Equals(trimmed, ServiceActor.Remote, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(trimmed, ServiceActor.Local, StringComparison.OrdinalIgnoreCase))
                return trimmed;
        }
        return !string.IsNullOrWhiteSpace(brandingTech) ? CleanTech(brandingTech) : null;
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
