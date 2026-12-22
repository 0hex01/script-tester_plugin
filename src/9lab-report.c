/* Terminal9 9lab — GTK report window (native plugin).
 *
 * Reads a 9lab-gui-v1 payload written by 9lab.py and renders the Script
 * Laboratory dashboard inside a Terminal9 window: headline scores, one
 * monitor card per command with a severity gauge, plus a threat list with
 * explanations and the behavioral event log.
 */
#include "terminal9-native-plugin.h"
#include <stdio.h>
#include <string.h>

static const char *level_color(const char *level)
{
    if (!strcmp(level, "crit") || !strcmp(level, "high")) return "#b00020";
    if (!strcmp(level, "warn")) return "#c07000";
    if (!strcmp(level, "low") || !strcmp(level, "info")) return "#5a7800";
    return "#2e8b46";
}

static const char *level_text(const char *level)
{
    if (!strcmp(level, "crit")) return "CRITICAL";
    if (!strcmp(level, "high")) return "HIGH";
    if (!strcmp(level, "warn")) return "WARN";
    if (!strcmp(level, "low")) return "LOW";
    if (!strcmp(level, "info")) return "INFO";
    return "OK";
}

static void set_css(GtkWidget *widget, const char *rule)
{
    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css, rule, -1, NULL);
    gtk_style_context_add_provider(gtk_widget_get_style_context(widget),
        GTK_STYLE_PROVIDER(css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);
}

/* One monitor card: command name, colored severity label, a severity
 * gauge (GtkLevelBar 0-100) and a detail line. */
static GtkWidget *monitor_card(const char *name, const char *level,
                               const char *detail, int score)
{
    GtkWidget *frame = gtk_frame_new(NULL);
    gtk_widget_set_size_request(frame, 215, 110);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_container_set_border_width(GTK_CONTAINER(box), 8);
    gtk_container_add(GTK_CONTAINER(frame), box);

    GtkWidget *title = gtk_label_new(NULL);
    char *markup = g_markup_printf_escaped("<b>%s</b>", name);
    gtk_label_set_markup(GTK_LABEL(title), markup);
    g_free(markup);
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), title, FALSE, FALSE, 0);

    GtkWidget *lvl = gtk_label_new(NULL);
    char *lm = g_markup_printf_escaped(
        "<span foreground='%s'><b>%s</b> %d%%</span>", level_color(level),
        level_text(level), score);
    gtk_label_set_markup(GTK_LABEL(lvl), lm);
    g_free(lm);
    gtk_widget_set_halign(lvl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), lvl, FALSE, FALSE, 0);

    GtkWidget *gauge = gtk_level_bar_new_for_interval(0, 100);
    gtk_level_bar_set_mode(GTK_LEVEL_BAR(gauge), GTK_LEVEL_BAR_MODE_CONTINUOUS);
    gtk_level_bar_set_value(GTK_LEVEL_BAR(gauge), score);
    /* severity offsets so the bar fills in the level's color band */
    gtk_level_bar_add_offset_value(GTK_LEVEL_BAR(gauge), "low", 35.0);
    gtk_level_bar_add_offset_value(GTK_LEVEL_BAR(gauge), "high", 70.0);
    gtk_level_bar_add_offset_value(GTK_LEVEL_BAR(gauge), "full", 100.0);
    gtk_widget_set_size_request(gauge, 190, 8);
    gtk_box_pack_start(GTK_BOX(box), gauge, FALSE, FALSE, 2);
    if (score >= 70) set_css(gauge, "levelbar block.high { background-color: #b00020; }");
    else if (score >= 35) set_css(gauge, "levelbar block.full { background-color: #c07000; }");

    GtkWidget *det = gtk_label_new(detail);
    gtk_widget_set_halign(det, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(det), TRUE);
    gtk_box_pack_start(GTK_BOX(box), det, TRUE, TRUE, 0);
    return frame;
}

static GtkWidget *score_row(const char *label, int value, gboolean risk)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    GtkWidget *lbl = gtk_label_new(NULL);
    char *m = g_markup_printf_escaped("%s  <b>%d/100</b>", label, value);
    gtk_label_set_markup(GTK_LABEL(lbl), m);
    g_free(m);
    gtk_widget_set_size_request(lbl, 230, -1);
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);

    GtkWidget *bar = gtk_level_bar_new_for_interval(0, 100);
    gtk_level_bar_set_mode(GTK_LEVEL_BAR(bar), GTK_LEVEL_BAR_MODE_CONTINUOUS);
    gtk_level_bar_set_value(GTK_LEVEL_BAR(bar), value);
    gtk_widget_set_size_request(bar, 300, -1);
    gtk_box_pack_start(GTK_BOX(box), bar, FALSE, FALSE, 6);
    if (risk && value >= 70) set_css(bar, "levelbar block.full { background-color: #b00020; }");
    else if (risk && value >= 35) set_css(bar, "levelbar block.full { background-color: #c07000; }");
    return box;
}

/* One threat row: colored severity tag + explanation + offending excerpt. */
static GtkWidget *threat_row(const char *sev, const char *cat, const char *line,
                             const char *label, const char *excerpt)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    gtk_container_set_border_width(GTK_CONTAINER(box), 4);

    char *head = g_markup_printf_escaped(
        "<span foreground='%s'><b>%-8s</b></span> <b>%s</b>%s%s%s  —  %s",
        level_color(sev), level_text(sev), cat,
        *line ? "  line " : "", line, *line ? "" : "",
        label);
    GtkWidget *l1 = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(l1), head);
    g_free(head);
    gtk_widget_set_halign(l1, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(l1), TRUE);
    gtk_box_pack_start(GTK_BOX(box), l1, FALSE, FALSE, 0);

    if (excerpt && *excerpt) {
        char *ex = g_markup_printf_escaped("<span font='monospace 9' "
                                           "foreground='#555555'>%s</span>", excerpt);
        GtkWidget *l2 = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(l2), ex);
        g_free(ex);
        gtk_widget_set_halign(l2, GTK_ALIGN_START);
        gtk_label_set_line_wrap(GTK_LABEL(l2), TRUE);
        gtk_box_pack_start(GTK_BOX(box), l2, FALSE, FALSE, 0);
    }
    return box;
}

static GtkWidget *report_window(const Terminal9NativeHostV1 *host, GtkWidget *window,
                                const gchar *target, gboolean private_mode,
                                gpointer *instance, GError **error)
{
    (void)private_mode;
    (void)instance;
    g_autofree gchar *text = NULL;
    if (!target || !g_file_get_contents(target, &text, NULL, error))
        return NULL;

    host->set_window_title(window, "9lab — Terminal9 Script Laboratory");
    gtk_window_set_default_size(GTK_WINDOW(window), 940, 720);

    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(outer), 16);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_add(GTK_CONTAINER(scroll), box);
    gtk_box_pack_start(GTK_BOX(outer), scroll, TRUE, TRUE, 0);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title),
        "<big><b>Terminal9 Script Laboratory</b></big>");
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), title, FALSE, FALSE, 0);

    GtkWidget *flow = NULL;
    GtkWidget *findings = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(findings), GTK_SELECTION_NONE);
    GtkWidget *events = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(events), GTK_SELECTION_NONE);
    gboolean saw_findings = FALSE, saw_events = FALSE;
    char script[256] = "", band[64] = "", lang[32] = "";
    int risk = -1, quality = -1, lines = 0;

    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (!strncmp(line, "script=", 7)) g_strlcpy(script, line + 7, sizeof script);
        else if (!strncmp(line, "band=", 5)) g_strlcpy(band, line + 5, sizeof band);
        else if (!strncmp(line, "lang=", 5)) g_strlcpy(lang, line + 5, sizeof lang);
        else if (!strncmp(line, "risk=", 5)) risk = atoi(line + 5);
        else if (!strncmp(line, "quality=", 8)) quality = atoi(line + 8);
        else if (!strncmp(line, "lines=", 6)) lines = atoi(line + 6);
        else if (!strncmp(line, "item|", 5)) {
            /* item|name|level|detail|score */
            char *name = line + 5, *lv = strchr(name, '|'), *det = NULL, *sc = NULL;
            int score = 0;
            if (!lv) continue;
            *lv++ = '\0';
            det = strchr(lv, '|');
            if (det) {
                *det++ = '\0';
                sc = strchr(det, '|');
                if (sc) *sc++ = '\0';
            }
            if (sc) score = atoi(sc);
            if (!flow) {
                flow = gtk_flow_box_new();
                gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(flow), 4);
                gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(flow), GTK_SELECTION_NONE);
            }
            gtk_flow_box_insert(GTK_FLOW_BOX(flow),
                                monitor_card(name, lv, det ? det : "", score), -1);
        } else if (!strncmp(line, "finding|", 8)) {
            /* finding|sev|cat|line|label|excerpt */
            char *sev = line + 8, *cat = strchr(sev, '|'), *ln = NULL,
                 *lbl = NULL, *ex = NULL;
            if (!cat) continue;
            *cat++ = '\0';
            ln = strchr(cat, '|');
            if (!ln) continue;
            *ln++ = '\0';
            lbl = strchr(ln, '|');
            if (lbl) {
                *lbl++ = '\0';
                ex = strchr(lbl, '|');
                if (ex) *ex++ = '\0';
            }
            gtk_container_add(GTK_CONTAINER(findings),
                              threat_row(sev, cat, ln, lbl ? lbl : "", ex));
            saw_findings = TRUE;
        } else if (!strncmp(line, "event|", 6)) {
            char *tag = line + 6, *txt = strchr(tag, '|');
            if (txt) *txt++ = '\0';
            char *row = g_strdup_printf("[%s] %s", tag, txt ? txt : "");
            GtkWidget *l = gtk_label_new(row);
            g_free(row);
            gtk_widget_set_halign(l, GTK_ALIGN_START);
            gtk_container_add(GTK_CONTAINER(events), l);
            saw_events = TRUE;
        }
    }

    if (*script) {
        char *m = g_markup_printf_escaped("<b>%s</b>  ·  %s · %d lines · %s",
                                          script, lang, lines, band);
        GtkWidget *sub = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(sub), m);
        g_free(m);
        gtk_widget_set_halign(sub, GTK_ALIGN_START);
        char *rule = g_strdup_printf("label { color: %s; }",
            risk >= 70 ? "#b00020" : risk >= 35 ? "#c07000" : "#2e8b46");
        set_css(sub, rule);
        g_free(rule);
        gtk_box_pack_start(GTK_BOX(box), sub, FALSE, FALSE, 0);
    }
    if (risk >= 0)
        gtk_box_pack_start(GTK_BOX(box), score_row("Security risk score", risk, TRUE),
                           FALSE, FALSE, 0);
    if (quality >= 0)
        gtk_box_pack_start(GTK_BOX(box), score_row("Code quality score", quality, FALSE),
                           FALSE, FALSE, 0);
    if (flow) {
        GtkWidget *h = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(h), "<b>Per-command severity gauges</b>");
        gtk_widget_set_halign(h, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), h, FALSE, FALSE, 4);
        gtk_box_pack_start(GTK_BOX(box), flow, FALSE, FALSE, 0);
    }
    if (saw_events) {
        GtkWidget *h = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(h), "<b>Behavioral findings</b>");
        gtk_widget_set_halign(h, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), h, FALSE, FALSE, 4);
        gtk_box_pack_start(GTK_BOX(box), events, FALSE, FALSE, 0);
    }
    if (saw_findings) {
        GtkWidget *h = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(h), "<b>Threats</b>");
        gtk_widget_set_halign(h, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), h, FALSE, FALSE, 4);
        gtk_box_pack_start(GTK_BOX(box), findings, FALSE, FALSE, 0);
    }
    GtkWidget *note = gtk_label_new(
        "Heuristic indicators — not malware verdicts. Generated by 9lab 1.0.");
    gtk_widget_set_halign(note, GTK_ALIGN_START);
    gtk_box_pack_end(GTK_BOX(box), note, FALSE, FALSE, 4);
    return outer;
}

G_MODULE_EXPORT const Terminal9NativePluginV1 *
terminal9_native_plugin_init_v1(const Terminal9NativeHostV1 *host)
{
    static const Terminal9NativePluginV1 plugin = {
        TERMINAL9_NATIVE_PLUGIN_ABI_VERSION, sizeof(Terminal9NativePluginV1),
        "9lab-1.0", "9lab Script Laboratory 1.0", report_window, NULL
    };
    if (!host || host->abi_version != TERMINAL9_NATIVE_PLUGIN_ABI_VERSION)
        return NULL;
    return &plugin;
}
