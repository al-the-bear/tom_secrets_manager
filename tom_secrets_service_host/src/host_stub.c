// Copyright (c) 2026 Peter Nicolai Alexis Kyaw
// SPDX-License-Identifier: BSD-3-Clause
//
// The service host outside Windows: there is no Windows service to host, so
// it says so and exits 2 (`--version` prints the version).
#include <stdio.h>
#include <string.h>

#ifndef TSH_VERSION
#define TSH_VERSION "0.0.0"
#endif

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("tom-secrets-service-host %s\n", TSH_VERSION);
        return 0;
    }
    fprintf(stderr,
            "tom-secrets-service-host %s: the Windows service host of the Tom Secrets "
            "Manager's secrets service.\nIt is for Windows only.\n",
            TSH_VERSION);
    return 2;
}
