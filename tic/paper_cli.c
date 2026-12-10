/* CLI and result reporting for Google's cipher benchmark templates. */
#include "paper_benchmark.h"

#include <glob.h>
#include <limits.h>

struct cipherbench_params g_params = { .bufsize = 4096, .ntries = 20 };
static bool include_key_setup = true;
u64 cpu_frequency_kHz;

_Noreturn void assertion_failed(const char *expr, const char *file, int line)
{
    fprintf(stderr, "%s:%d: assertion failed: %s\n", file, line, expr);
    abort();
}

void show_result(const char *name, const char *direction, const char *impl,
                 u64 bytes, u64 elapsed)
{
    ASSERT(elapsed > 0);
    double cpb = (double)elapsed * cpu_frequency_kHz / (1e6 * bytes);
    printf("%s %s%s (%s)   %.3f cpb (%" PRIu64 " KB/s)\n", name, direction,
           include_key_setup ? " with key setup" : "", impl, cpb, KB_per_s(bytes, elapsed));
}

/* As in the original benchmark, derive estimated cpb from the configured
 * maximum clock. It is not a hardware cycle counter. Read-only sysfs access. */
static unsigned long max_cpu_khz(void)
{
    unsigned long highest = 0;
    glob_t paths = {0};
    if (glob("/sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_max_freq",
             0, NULL, &paths) == 0) {
        for (size_t i = 0; i < paths.gl_pathc; ++i) {
            FILE *file = fopen(paths.gl_pathv[i], "r");
            unsigned long frequency;
            if (file != NULL) {
                if (fscanf(file, "%lu", &frequency) == 1 && frequency > highest)
                    highest = frequency;
                fclose(file);
            }
        }
    }
    globfree(&paths);
    return highest;
}

/* Both upstream benchmarks accept signed-int message lengths and trial counts. */
static int positive_integer(const char *s)
{
    if (*s < '0' || *s > '9')
        return 0;
    char *end;
    unsigned long value = strtoul(s, &end, 10);
    return *end == '\0' && value <= INT_MAX ? value : 0;
}

int main(int argc, char **argv)
{
    bool selftest = false;
    bool with_key_setup = false;
    bool without_key_setup = false;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strncmp(arg, "--bufsize=", 10) == 0)
            g_params.bufsize = positive_integer(arg + 10);
        else if (strncmp(arg, "--ntries=", 9) == 0)
            g_params.ntries = positive_integer(arg + 9);
        else if (strcmp(arg, "--with-key-setup") == 0)
            with_key_setup = true;
        else if (strcmp(arg, "--without-key-setup") == 0)
            without_key_setup = true;
        else if (strcmp(arg, "--selftest") == 0)
            selftest = true;
        else {
            bool help = strcmp(arg, "--help") == 0;
            fprintf(help ? stdout : stderr,
                    "Usage: %s [--bufsize=N] [--ntries=N] [--with-key-setup|--without-key-setup] [--selftest]\n",
                    argv[0]);
            return help ? EXIT_SUCCESS : EXIT_FAILURE;
        }
    }
    if (with_key_setup && without_key_setup) {
        fputs("--with-key-setup and --without-key-setup cannot be used together.\n", stderr);
        return EXIT_FAILURE;
    }
    include_key_setup = !without_key_setup;
    if (g_params.bufsize < paper_min_length || g_params.ntries == 0) {
        fprintf(stderr, "Require --bufsize >= %d and --ntries >= 1 (integers up to %d)\n",
                paper_min_length, INT_MAX);
        return EXIT_FAILURE;
    }
    if (selftest) {
        tic_selftest();
        puts("Self-tests passed.");
        return EXIT_SUCCESS;
    }
    printf("Benchmark parameters:\n\tbufsize\t\t%d\n\tntries\t\t%d\n\n",
           g_params.bufsize, g_params.ntries);
    cpu_frequency_kHz = max_cpu_khz();
    if (cpu_frequency_kHz == 0)
        fputs("Maximum CPU frequency unavailable; estimated cpb is 0.000.\n", stderr);
    else
        fprintf(stderr, "Maximum CPU frequency for estimated cpb: %" PRIu64 " kHz\n", cpu_frequency_kHz);
    paper_benchmark(include_key_setup);
    return EXIT_SUCCESS;
}
