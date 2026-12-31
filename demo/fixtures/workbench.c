/* DEFILE educational fixture, Apache-2.0.
 * Compile and inspect only. main uses fixed public text and never reads input.
 * Other functions intentionally illustrate static-analysis patterns. Embedded
 * software/version/applet banners are synthetic, not linked implementations. */
extern char *strcpy(char *, const char *);
extern int snprintf(char *, unsigned long, const char *, ...);
extern int printf(const char *, ...);
extern int puts(const char *);
extern char *getenv(const char *);

#ifndef COMPONENT_BANNER
#define COMPONENT_BANNER "DEFILE educational controller"
#endif
#ifndef APPLET_NAMES
#define APPLET_NAMES "echo\0printf\0httpd\0wget\0tar\0awk\0ash\0telnetd\0tftpd\0"
#endif
const char component_banner[] = COMPONENT_BANNER;
const char fixture_notice[] = "Synthetic component/version/applet signals; no named component implementation is bundled.";
const char applet_names[] = APPLET_NAMES;

__attribute__((noinline)) void copy_profile(const char *text) {
    char buffer[128];
#ifdef HARDENED
    snprintf(buffer, sizeof buffer, "%s", text);
#else
    strcpy(buffer, text);
#endif
    puts(buffer);
}
__attribute__((noinline)) void format_event(const char *text) {
#ifdef HARDENED
    printf("%s", text);
#else
    printf(text);
#endif
}
__attribute__((noinline)) void normalize_profile(const char *text) {
    copy_profile(text);
    format_event(text);
}
/* Never called by main. Records a real call-graph source-to-sink example. */
__attribute__((noinline)) void review_request_path(void) {
    const char *value = getenv("DEFILE_EDUCATIONAL_INPUT");
    normalize_profile(value ? value : "public educational fixture");
}
int main(void) {
    puts(component_banner);
    puts(fixture_notice);
    puts(applet_names);
    return 0;
}
