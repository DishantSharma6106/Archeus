/* SPDX-License-Identifier: Apache-2.0 */
/*
 * forky.c — bounded sustained "fork-bomb" for testing the Archeus detector.
 *
 * Spawns @per_sec child processes (each child exits immediately) every second
 * for @seconds seconds, then optionally sits in a CPU loop so the scheduler
 * has something to throttle.
 *
 * Designed to be safe on a real workstation: bounded fork count, no recursion,
 * children exit before forking themselves. Wrap in `unshare -f --pid` if you
 * want extra blast-radius isolation.
 *
 * Build:   cc -O2 -o tests/forky tests/forky.c
 * Run:     tests/forky 100 12 5    # 100 forks/s × 12s, then 5s CPU
 *          tests/forky 200 1 0     # one-shot 200 forks, no CPU
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <time.h>

int main(int argc, char **argv) {
    int per_sec     = (argc > 1) ? atoi(argv[1]) : 100;
    int seconds     = (argc > 2) ? atoi(argv[2]) : 12;
    int cpu_seconds = (argc > 3) ? atoi(argv[3]) : 5;

    fprintf(stderr, "forky: pid=%d, %d forks/s × %ds, then %ds CPU\n",
            getpid(), per_sec, seconds, cpu_seconds);

    for (int s = 0; s < seconds; s++) {
        struct timespec t0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < per_sec; i++) {
            pid_t p = fork();
            if (p == 0) {
                _exit(0);
            }
            if (p < 0) {
                perror("fork");
                break;
            }
        }
        /* Reap zombies for this burst. */
        while (waitpid(-1, NULL, WNOHANG) > 0) { }

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed_ms = (now.tv_sec - t0.tv_sec) * 1000 +
                          (now.tv_nsec - t0.tv_nsec) / 1000000;
        long sleep_ms = 1000 - elapsed_ms;
        if (sleep_ms > 0) {
            struct timespec ts = {sleep_ms / 1000, (sleep_ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
    }
    /* Final reap. */
    while (waitpid(-1, NULL, WNOHANG) > 0) { }

    if (cpu_seconds > 0) {
        struct timespec t0, now;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        volatile long acc = 0;
        for (;;) {
            for (int i = 0; i < 1000000; i++) acc += i;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec - t0.tv_sec >= cpu_seconds) break;
        }
        fprintf(stderr, "forky: CPU loop done acc=%ld\n", acc);
    }
    return 0;
}
