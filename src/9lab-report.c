/* Terminal9 9lab — GTK report window (native plugin).
 *
 * Reads a 9lab-gui-v1 payload written by 9lab.py and renders the Script
 * Laboratory dashboard inside a Terminal9 window: headline scores, one
 * monitor card per command with a severity gauge, plus a threat list with
 * explanations and the behavioral event log.
 */
#include "terminal9-native-plugin.h"
#include "terminal9-window-controls.h"
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>

static const char *level_color(const char *level)
{
    if (!strcmp(level, "crit") || !strcmp(level, "high")) return "#b00020";
    if (!strcmp(level, "warn") || !strcmp(level, "failed")) return "#c07000";
    if (!strcmp(level, "low") || !strcmp(level, "info")) return "#5a7800";
    if (!strcmp(level, "running")) return "#3584e4";
    if (!strcmp(level, "idle")) return "#808890";
    return "#2e8b46";
}

static const char *level_text(const char *level)
{
    if (!strcmp(level, "crit")) return "CRITICAL";
    if (!strcmp(level, "high")) return "HIGH";
    if (!strcmp(level, "warn")) return "WARN";
    if (!strcmp(level, "failed")) return "FAILED";
    if (!strcmp(level, "low")) return "LOW";
    if (!strcmp(level, "info")) return "INFO";
    if (!strcmp(level, "running")) return "RUNNING";
    if (!strcmp(level, "idle")) return "NOT RUN";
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
    gboolean measured = strcmp(level, "idle") && strcmp(level, "running") && strcmp(level, "failed");
    g_autofree char *value = !measured ? g_strdup("") : g_strdup_printf(" %d%%", score);
    char *lm = g_markup_printf_escaped(
        "<span foreground='%s'><b>%s</b>%s</span>", level_color(level),
        level_text(level), value);
    gtk_label_set_markup(GTK_LABEL(lvl), lm);
    g_free(lm);
    gtk_widget_set_halign(lvl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), lvl, FALSE, FALSE, 0);

    GtkWidget *gauge = gtk_level_bar_new_for_interval(0, 100);
    gtk_level_bar_set_mode(GTK_LEVEL_BAR(gauge), GTK_LEVEL_BAR_MODE_CONTINUOUS);
    gtk_level_bar_set_value(GTK_LEVEL_BAR(gauge), score);
    gtk_widget_set_size_request(gauge, 190, 8);
    gtk_box_pack_start(GTK_BOX(box), gauge, FALSE, FALSE, 2);
    g_autofree char *css = g_strdup_printf(
        "levelbar block.filled { background-image: none; background-color: %s; }", level_color(level));
    set_css(gauge, css);

    GtkWidget *det = gtk_label_new(detail);
    gtk_widget_set_halign(det, GTK_ALIGN_START);
    gtk_label_set_line_wrap(GTK_LABEL(det), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(det), 26);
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
    // Keep risk boundaries aligned with band() in the report generator.
    static const char *risk_labels[] = {"Info", "Warn", "Moderate", "Severe"};
    static const char *quality_labels[] = {"Poor", "Moderate", "Good", "Excellent"};
    static const char *colors[] = {"#299859", "#b28a19", "#db711c", "#da3445"};
    int index = risk ? (value >= 10) + (value >= 35) + (value >= 70)
                     : (value >= 50) + (value >= 70) + (value >= 90);
    const char *color = colors[risk ? index : 3 - index];
    const char *rating = risk ? risk_labels[index] : quality_labels[index];
    g_autofree char *css = g_strdup_printf(
        "levelbar block.filled { background-image: none; background-color: %s; }", color);
    set_css(bar, css);
    GtkWidget *status = gtk_label_new(NULL);
    g_autofree char *markup = g_markup_printf_escaped(
        "<span foreground='%s'><b>%s</b></span>", color, rating);
    gtk_label_set_markup(GTK_LABEL(status), markup);
    gtk_box_pack_start(GTK_BOX(box), status, FALSE, FALSE, 0);
    return box;
}

static void finding_text(GtkWidget *box, const char *text, gboolean code)
{
    if (!text || !*text) return;
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_line_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    if (code) set_css(label, "label { font-family: monospace; }");
    gtk_box_pack_start(GTK_BOX(box), label, FALSE, FALSE, 0);
}

static GtkWidget *threat_row(const char *sev, const char *monitor, const char *line,
                             const char *label, const char *why, const char *excerpt)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_container_set_border_width(GTK_CONTAINER(box), 10);
    g_autofree char *location = atoi(line) > 0 ? g_strdup_printf("Line %s", line)
                                               : g_strdup("File-wide");
    g_autofree char *head = g_markup_printf_escaped(
        "<b>%s</b>   %s   <span foreground='%s'><b>%s</b></span>",
        monitor, location, level_color(sev), level_text(sev));
    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title), head);
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), title, FALSE, FALSE, 0);
    finding_text(box, label, FALSE);
    finding_text(box, excerpt, TRUE);
    finding_text(box, why, FALSE);
    return box;
}

// Render one page per monitor, even when a scan has thousands of findings.
#define PAGE_SIZE 25
static void display_page(GtkSpinButton *page, gpointer data)
{
    GtkTextBuffer *buffer = GTK_TEXT_BUFFER(data);
    GPtrArray *entries = g_object_get_data(G_OBJECT(page), "entries");
    guint first = (gtk_spin_button_get_value_as_int(page) - 1) * PAGE_SIZE;
    g_autoptr(GString) text = g_string_new(NULL);
    for (guint i = first; i < MIN(first + PAGE_SIZE, entries->len); i++)
        g_string_append(text, g_ptr_array_index(entries, i));
    gtk_text_buffer_set_text(buffer, text->str, -1);
}

static void add_pages(gpointer key, gpointer value, gpointer unused)
{
    (void)unused;
    (void)key;
    GtkWidget *section = GTK_WIDGET(value);
    GPtrArray *entries = g_object_get_data(G_OBJECT(section), "entries");
    if (!entries) return;
    GtkWidget *view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(view), GTK_WRAP_WORD_CHAR);
    GtkTextBuffer *buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    guint pages = (entries->len + PAGE_SIZE - 1) / PAGE_SIZE;
    GtkWidget *page = gtk_spin_button_new_with_range(1, pages, 1);
    g_object_set_data(G_OBJECT(page), "entries", entries);
    GtkWidget *controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    g_autofree char *total = g_strdup_printf("of %u", pages);
    gtk_box_pack_start(GTK_BOX(controls), gtk_label_new("Page"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(controls), page, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(controls), gtk_label_new(total), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(section), controls, FALSE, FALSE, 0);
    gtk_widget_set_no_show_all(controls, pages == 1);
    g_signal_connect_object(page, "value-changed", G_CALLBACK(display_page), buffer, 0);
    display_page(GTK_SPIN_BUTTON(page), buffer);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll), 360);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_container_add(GTK_CONTAINER(scroll), view);
    gtk_box_pack_start(GTK_BOX(section), scroll, FALSE, FALSE, 0);
}

static void append_detail(GtkWidget *section, char *detail)
{
    GPtrArray *entries = g_object_get_data(G_OBJECT(section), "entries");
    if (!entries) {
        entries = g_ptr_array_new_with_free_func(g_free);
        g_object_set_data_full(G_OBJECT(section), "entries", entries, (GDestroyNotify)g_ptr_array_unref);
    }
    g_ptr_array_add(entries, detail);
}

static GtkWidget *report_body(char *text)
{
    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(outer), 16);
    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_add(GTK_CONTAINER(scroll), box);
    gtk_box_pack_start(GTK_BOX(outer), scroll, TRUE, TRUE, 0);

    GtkWidget *title = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(title),
        "<big><b>Terminal9 File and Script Laboratory</b></big>");
    gtk_widget_set_halign(title, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), title, FALSE, FALSE, 0);

    GtkWidget *flow = NULL;
    GtkWidget *findings = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(findings), GTK_SELECTION_NONE);
    GtkWidget *events = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(events), GTK_SELECTION_NONE);
    // The numbered command label is shared by the gauge and its detail rows.
    g_autoptr(GHashTable) sections = g_hash_table_new(g_str_hash, g_str_equal);
    guint number = 0, count = 0;
    for (const char *p = text; count <= 100 && (p = strstr(p, "\nfinding|")); p += 9)
        count++;
    const gboolean compact = count > 100;
    gboolean saw_events = FALSE;
    char script[256] = "", lang[32] = "";
    int risk = -1, quality = -1, lines = 0;
    const char *risk_note = NULL, *quality_note = NULL;
    const char *integrity = NULL, *purpose = NULL, *priority = NULL;
    g_autoptr(GString) summary = g_string_new(NULL);

    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (!strncmp(line, "script=", 7)) g_strlcpy(script, line + 7, sizeof script);
        else if (!strncmp(line, "lang=", 5)) g_strlcpy(lang, line + 5, sizeof lang);
        else if (!strncmp(line, "summary=", 8)) {
            if (summary->len) g_string_append_c(summary, '\n');
            g_string_append(summary, line + 8);
        }
        else if (!strncmp(line, "integrity=", 10)) integrity = line + 10;
        else if (!strncmp(line, "purpose=", 8)) purpose = line + 8;
        else if (!strncmp(line, "priority=", 9)) priority = line + 9;
        else if (!strncmp(line, "risk_note=", 10)) risk_note = line + 10;
        else if (!strncmp(line, "quality_note=", 13)) quality_note = line + 13;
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
            g_autofree char *heading = g_strdup_printf("%02u. %s", ++number, name);
            gtk_flow_box_insert(GTK_FLOW_BOX(flow), monitor_card(heading, lv, det ? det : "", score), -1);

            GtkWidget *section = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);
            gtk_container_set_border_width(GTK_CONTAINER(section), 8);
            g_autofree char *summary = g_markup_printf_escaped(
                "<b>%s</b>   <span foreground='%s'>%s</span>   %s",
                heading, level_color(lv), level_text(lv), det ? det : "");
            GtkWidget *label = gtk_label_new(NULL);
            gtk_label_set_markup(GTK_LABEL(label), summary);
            gtk_label_set_xalign(GTK_LABEL(label), 0);
            gtk_label_set_line_wrap(GTK_LABEL(label), TRUE);
            gtk_box_pack_start(GTK_BOX(section), label, FALSE, FALSE, 0);
            gtk_container_add(GTK_CONTAINER(findings), section);
            g_object_set_data_full(G_OBJECT(section), "monitor", g_steal_pointer(&heading), g_free);
            g_hash_table_insert(sections, name, section);
        } else if (!strncmp(line, "note|", 5)) {
            g_auto(GStrv) fields = g_strsplit(line + 5, "|", 2);
            if (g_strv_length(fields) != 2) continue;
            GtkWidget *section = g_hash_table_lookup(sections, fields[0]);
            if (section && strlen(fields[1]) > 2048)
                append_detail(section, g_strconcat(fields[1], "\n\n", NULL));
            else if (section)
                finding_text(section, fields[1], FALSE);
        } else if (!strncmp(line, "finding|", 8)) {
            // Keep shell pipelines in the final field intact. Older reports
            // used a single field for the excerpt, without an explanation.
            g_auto(GStrv) fields = g_strsplit(line + 8, "|", 6);
            if (g_strv_length(fields) < 5) continue;
            const char *why = fields[5] ? fields[4] : NULL;
            const char *excerpt = fields[5] ? fields[5] : fields[4];
            const char *category = !strcmp(fields[1], "malicious") ? "malware" : fields[1];
            g_autofree char *command = g_strconcat("9", category, NULL);
            GtkWidget *section = g_hash_table_lookup(sections, command);
            const char *heading = section ? g_object_get_data(G_OBJECT(section), "monitor") : command;
            if (compact && section) {
                g_autofree char *location = atoi(fields[2]) > 0 ? g_strdup_printf("Line %s", fields[2])
                                                               : g_strdup("File-wide");
                append_detail(section, g_strdup_printf("%s   %s   %s\n%s\n%s%s%s\n\n", heading,
                    location, level_text(fields[0]), fields[3], excerpt, *excerpt ? "\n" : "", why ? why : ""));
                continue;
            }
            GtkWidget *row = threat_row(fields[0], heading, fields[2], fields[3], why, excerpt);
            if (section)
                gtk_box_pack_start(GTK_BOX(section), row, FALSE, FALSE, 0);
            else
                gtk_container_add(GTK_CONTAINER(findings), row);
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

    g_hash_table_foreach(sections, add_pages, NULL);
    if (*script && risk >= 0) {
        char *m = quality < 0 ? g_markup_printf_escaped("<b>%s</b>  ·  %s", script, lang)
                              : g_markup_printf_escaped("<b>%s</b>  ·  %s · %d lines", script, lang, lines);
        GtkWidget *sub = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(sub), m);
        g_free(m);
        gtk_widget_set_halign(sub, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), sub, FALSE, FALSE, 0);
    }
    if (!*script) {
        GtkWidget *hint = gtk_label_new("Run 9lab <file> in the parent pane to review a file.");
        gtk_widget_set_halign(hint, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), hint, FALSE, FALSE, 0);
    }
    if (risk >= 0) {
        GtkWidget *row = score_row("Security risk score", risk, TRUE);
        gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
        finding_text(row, risk_note, FALSE);
    }
    if (quality >= 0) {
        GtkWidget *row = score_row("Code quality score", quality, FALSE);
        gtk_box_pack_start(GTK_BOX(box), row, FALSE, FALSE, 0);
        finding_text(row, quality_note, FALSE);
    } else if (quality_note) {
        finding_text(box, quality_note, FALSE);
    }
    finding_text(box, integrity, FALSE);
    finding_text(box, purpose, FALSE);
    finding_text(box, priority, FALSE);
    if (flow) {
        GtkWidget *h = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(h), "<b>Per-command severity gauges</b>");
        gtk_widget_set_halign(h, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), h, FALSE, FALSE, 4);
        gtk_box_pack_start(GTK_BOX(box), flow, FALSE, FALSE, 0);
    }
    GtkWidget *heading = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(heading), "<b>Findings by monitor</b>");
    gtk_widget_set_halign(heading, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), heading, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(box), findings, FALSE, FALSE, 0);
    if (saw_events)
        gtk_box_pack_start(GTK_BOX(box), gtk_label_new("Runtime observations"), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), events, FALSE, FALSE, 0);
    GtkWidget *note = gtk_label_new(
        "Heuristic indicators — not malware verdicts. Generated by 9lab 1.3.");
    gtk_widget_set_halign(note, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), note, FALSE, FALSE, 4);
    if (summary->len) {
        GtkWidget *title = gtk_label_new(NULL);
        gtk_label_set_markup(GTK_LABEL(title), "<b>What this script does</b>");
        gtk_widget_set_halign(title, GTK_ALIGN_START);
        gtk_box_pack_start(GTK_BOX(box), title, FALSE, FALSE, 4);
        finding_text(box, summary->str, FALSE);
    }
    return outer;
}

static gboolean blink_cursor(gpointer data)
{
    GtkWidget *cursor = GTK_WIDGET(data);
    gtk_widget_set_opacity(cursor, gtk_widget_get_opacity(cursor) > 0 ? 0 : 1);
    return G_SOURCE_CONTINUE;
}

static void stop_blink(GtkWidget *widget, gpointer data)
{
    (void)widget;
    g_source_remove(GPOINTER_TO_UINT(data));
}

static void show_report(GtkWidget *container, char *text)
{
    const gboolean running = strstr(text, "\nrunning=1\n") != NULL;
    const char *status = strstr(text, "\nstatus=");
    GList *children = gtk_container_get_children(GTK_CONTAINER(container));
    for (GList *child = children; child; child = child->next)
        gtk_widget_destroy(GTK_WIDGET(child->data));
    g_list_free(children);

    if (running || status) {
        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
        gtk_widget_set_margin_start(row, 16);
        gtk_widget_set_margin_top(row, 8);
        gtk_box_pack_start(GTK_BOX(container), row, FALSE, FALSE, 0);
        g_autofree char *message = running ? g_strdup("9full running") :
            g_strndup(status + 8, strcspn(status + 8, "\n"));
        gtk_box_pack_start(GTK_BOX(row), gtk_label_new(message), FALSE, FALSE, 0);
        if (running) {
            GtkWidget *cursor = gtk_label_new("▌");
            gtk_box_pack_start(GTK_BOX(row), cursor, FALSE, FALSE, 0);
            guint timer = g_timeout_add(500, blink_cursor, cursor);
            g_signal_connect(cursor, "destroy", G_CALLBACK(stop_blink), GUINT_TO_POINTER(timer));
        }
    }
    gtk_box_pack_start(GTK_BOX(container), report_body(text), TRUE, TRUE, 0);
    gtk_widget_show_all(container);
}

static void report_changed(GFileMonitor *monitor, GFile *file, GFile *other,
                           GFileMonitorEvent event, gpointer data)
{
    (void)other;
    if (event != G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT && event != G_FILE_MONITOR_EVENT_CREATED)
        return;
    g_autofree char *text = NULL;
    if (!g_file_load_contents(file, NULL, &text, NULL, NULL, NULL)) return;
    if (!strstr(text, "\nrunning=1\n")) g_file_monitor_cancel(monitor);
    show_report(GTK_WIDGET(data), text);
}

#ifdef GDK_WINDOWING_X11
#include <gdk/gdkx.h>

// Terminal9 stamps each pane with its owning window process. Avoid moving
// an unrelated terminal if focus changed while the report was generated.
static GdkWindow *parent_terminal(GtkWidget *window)
{
    const char *owner = g_getenv("NINELAB_PARENT_PID");
    if (!owner || !*owner || !GDK_IS_X11_DISPLAY(gtk_widget_get_display(window))) return NULL;
    G_GNUC_BEGIN_IGNORE_DEPRECATIONS
    GList *stack = gdk_screen_get_window_stack(gtk_widget_get_screen(window));
    G_GNUC_END_IGNORE_DEPRECATIONS
    GdkWindow *parent = NULL;
    for (GList *item = g_list_last(stack); item && !parent; item = item->prev) {
        g_autofree guchar *pid = NULL;
        gint format, length;
        if (gdk_property_get(item->data, gdk_atom_intern_static_string("_NET_WM_PID"),
                             gdk_atom_intern_static_string("CARDINAL"), 0, 4, FALSE,
                             NULL, &format, &length, &pid) && format == 32 &&
            length >= (int)sizeof(gulong) && *(gulong *)pid == g_ascii_strtoull(owner, NULL, 10))
            parent = g_object_ref(item->data);
    }
    g_list_free_full(stack, g_object_unref);
    return parent;
}

static gboolean tile_windows(gpointer data)
{
    GtkWidget *window = data;
    if (!gtk_widget_get_mapped(window)) return G_SOURCE_REMOVE;
    g_autoptr(GdkWindow) parent = parent_terminal(window);
    if (!parent) return G_SOURCE_REMOVE;
    GdkDisplay *display = gtk_widget_get_display(window);
    GdkMonitor *monitor = gdk_display_get_monitor_at_window(display, parent);
    if (!monitor) return G_SOURCE_REMOVE;
    GdkRectangle area;
    gdk_monitor_get_workarea(monitor, &area);
    int width = area.width / 2;
    gdk_window_move_resize(parent, area.x, area.y, width - 8, area.height);
    gtk_window_move(GTK_WINDOW(window), area.x + width + 8, area.y);
    // GTK sizes exclude client-side decorations. Reserve the title bar and shadows.
    int content_width, content_height;
    gtk_window_get_size(GTK_WINDOW(window), &content_width, &content_height);
    GdkWindow *frame = gtk_widget_get_window(window);
    int extra_width = gdk_window_get_width(frame) - content_width;
    int extra_height = gdk_window_get_height(frame) - content_height;
    gtk_window_resize(GTK_WINDOW(window), area.width - width - 8 - extra_width, area.height - extra_height);
    return G_SOURCE_REMOVE;
}

static gboolean prepare_layout(gpointer data)
{
    GtkWidget *window = data;
    if (!gtk_widget_get_mapped(window)) return G_SOURCE_REMOVE;
    g_autoptr(GdkWindow) parent = parent_terminal(window);
    if (parent) {
        gdk_window_unfullscreen(parent);
        gdk_window_unmaximize(parent);
        // Allow the window manager to restore the original geometry first.
        g_timeout_add_full(G_PRIORITY_DEFAULT, 250, tile_windows, g_object_ref(window), g_object_unref);
    }
    return G_SOURCE_REMOVE;
}
#endif

static void dashboard_mapped(GtkWidget *window, gpointer data)
{
    g_signal_handlers_disconnect_by_func(window, dashboard_mapped, data);
    int fd = GPOINTER_TO_INT(data);
    (void)send(fd, "1", 1, MSG_NOSIGNAL);
    close(fd);
#ifdef GDK_WINDOWING_X11
    // The window manager publishes its stacking order after the map event.
    g_timeout_add_full(G_PRIORITY_DEFAULT, 150, prepare_layout, g_object_ref(window), g_object_unref);
#endif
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

    t9_setup_window_controls(window, NULL, NULL, NULL);
    host->set_window_title(window, "9lab — Terminal9 File and Script Laboratory");
    gtk_window_set_default_size(GTK_WINDOW(window), 940, 720);

    GtkWidget *container = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    if (strstr(text, "\nrunning=1\n")) {
        g_autoptr(GFile) file = g_file_new_for_path(target);
        GFileMonitor *monitor = g_file_monitor_file(file, G_FILE_MONITOR_NONE, NULL, error);
        if (!monitor) {
            gtk_widget_destroy(container);
            return NULL;
        }
        g_object_set_data_full(G_OBJECT(container), "report-monitor", monitor, g_object_unref);
        g_signal_connect_object(monitor, "changed", G_CALLBACK(report_changed), container, 0);
        // Pick up a result published between the initial read and registration.
        g_autofree char *latest = NULL;
        if (g_file_get_contents(target, &latest, NULL, NULL)) {
            g_free(text);
            text = g_steal_pointer(&latest);
        }
    }
    show_report(container, text);
    const char *ready = g_getenv("NINELAB_READY_FD");
    if (ready && atoi(ready) >= 3)
        g_signal_connect(window, "map", G_CALLBACK(dashboard_mapped), GINT_TO_POINTER(atoi(ready)));
    return container;
}

G_MODULE_EXPORT const Terminal9NativePluginV1 *
terminal9_native_plugin_init_v1(const Terminal9NativeHostV1 *host)
{
    static const Terminal9NativePluginV1 plugin = {
        TERMINAL9_NATIVE_PLUGIN_ABI_VERSION, sizeof(Terminal9NativePluginV1),
        "9lab-1.3", "9lab Script Laboratory 1.3", report_window, NULL
    };
    if (!host || host->abi_version != TERMINAL9_NATIVE_PLUGIN_ABI_VERSION)
        return NULL;
    return &plugin;
}
