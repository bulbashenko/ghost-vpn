/*
 * ghost-auth-dialog — hands NetworkManager's secret agent the client private
 * key, from the keyring or by asking for it.
 */

#include <locale.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <gtk/gtk.h>
#include <libsecret/secret.h>
#include <NetworkManager.h>

#define KEY "private-key"

/* The attributes nm-applet and GNOME Shell store agent-owned secrets under. */
static const SecretSchema schema = {
    "org.freedesktop.NetworkManager.Connection",
    SECRET_SCHEMA_DONT_MATCH_NAME,
    {
        { "connection-uuid", SECRET_SCHEMA_ATTRIBUTE_STRING },
        { "setting-name",    SECRET_SCHEMA_ATTRIBUTE_STRING },
        { "setting-key",     SECRET_SCHEMA_ATTRIBUTE_STRING },
        { NULL, 0 },
    }
};

static char *
ask(const char *name)
{
    if (!gtk_init_check(NULL, NULL))
        return NULL;

    GtkWidget *dialog = gtk_dialog_new_with_buttons("Ghost VPN", NULL, 0,
        "Cancel", GTK_RESPONSE_CANCEL, "Connect", GTK_RESPONSE_OK, NULL);
    gtk_dialog_set_default_response(GTK_DIALOG(dialog), GTK_RESPONSE_OK);

    GtkWidget *box = gtk_dialog_get_content_area(GTK_DIALOG(dialog));
    char *text = g_strdup_printf("Client private key for \"%s\":", name);
    gtk_box_pack_start(GTK_BOX(box), gtk_label_new(text), FALSE, FALSE, 8);
    g_free(text);

    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(entry), FALSE);
    gtk_entry_set_activates_default(GTK_ENTRY(entry), TRUE);
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 8);
    gtk_widget_show_all(dialog);

    char *value = NULL;
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_OK)
        value = g_strdup(gtk_entry_get_text(GTK_ENTRY(entry)));
    gtk_widget_destroy(dialog);
    return value;
}

int
main(int argc, char *argv[])
{
    char *uuid = NULL, *name = NULL, *service = NULL;
    gboolean interact = FALSE, retry = FALSE;
    GOptionEntry options[] = {
        { "uuid",              'u', 0, G_OPTION_ARG_STRING, &uuid,     NULL, NULL },
        { "name",              'n', 0, G_OPTION_ARG_STRING, &name,     NULL, NULL },
        { "service",           's', 0, G_OPTION_ARG_STRING, &service,  NULL, NULL },
        { "allow-interaction", 'i', 0, G_OPTION_ARG_NONE,   &interact, NULL, NULL },
        { "reprompt",          'r', 0, G_OPTION_ARG_NONE,   &retry,    NULL, NULL },
        { NULL }
    };
    setlocale(LC_ALL, "");   /* GOption converts arguments from the locale */
    GOptionContext *context = g_option_context_new(NULL);
    g_option_context_add_main_entries(context, options, NULL);
    g_option_context_set_ignore_unknown_options(context, TRUE);
    if (!g_option_context_parse(context, &argc, &argv, NULL) || !uuid || !name)
        return 1;
    g_option_context_free(context);

    GHashTable *data = NULL, *secrets = NULL;
    if (!nm_vpn_service_plugin_read_vpn_details(0, &data, &secrets))
        return 1;

    char *value = NULL;
    if (!retry) {
        value = g_strdup(g_hash_table_lookup(secrets, KEY));
        if (!value) {
            char *stored = secret_password_lookup_sync(&schema, NULL, NULL,
                "connection-uuid", uuid, "setting-name", "vpn",
                "setting-key", KEY, NULL);
            value = g_strdup(stored);
            secret_password_free(stored);
        }
    }
    if ((!value || !*value) && interact) {
        g_free(value);
        value = ask(name);
    }
    if (!value || !*value)
        return 1;

    printf(KEY "\n%s\n\n\n", value);
    fflush(stdout);

    /* NetworkManager's agent says when it has read the answer. */
    char line[16];
    while (fgets(line, sizeof line, stdin) && !g_str_has_prefix(line, "QUIT"))
        ;
    return 0;
}
