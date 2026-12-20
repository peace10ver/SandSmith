#include <glib.h>
#include <stdio.h>
#include <string.h>

/* Force GLib's fork/exec path so that its descriptor closing logic runs. */
static void child_setup(gpointer data) {
    (void)data;
}

int main(void) {
    gchar *argv[] = {"/bin/sh", "-c", "printf payload", NULL};
    gchar *output = NULL, *errors = NULL;
    gint status = 0;
    GError *error = NULL;
    gboolean spawned = g_spawn_sync(NULL, argv, NULL, 0, child_setup, NULL,
                                    &output, &errors, &status, &error);
    gboolean passed = spawned && g_spawn_check_exit_status(status, &error)
                       && output && strcmp(output, "payload") == 0;
    if (passed) {
        puts("REGRESSION_OK");
    } else {
        fprintf(stderr, "GLib spawn failed: %s; child stderr: %s\n",
                error ? error->message : "unexpected output", errors ? errors : "");
    }
    g_clear_error(&error);
    g_free(output);
    g_free(errors);
    return passed ? 0 : 1;
}
