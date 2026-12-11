#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <string>

void run_helper(const char* cmd) {
    // ruleid: H-CPP-001
    system(cmd);
}

void unsafe_buffer_and_cmd(int argc, char** argv) {
    char buf[64];
    const char* user_arg = argv[1];
    // ruleid: H-CPP-004
    strcpy(buf, user_arg);
    run_helper(buf);
}

void safe_numeric_cmd(int argc, char** argv) {
    int count = atoi(argv[1]);
    // ok: H-CPP-001
    system("echo ok");
    (void)count;
}

void unsafe_file_open() {
    const char* fname = getenv("REPORT_FILE");
    // ruleid: H-CPP-003
    fopen(fname, "r");
}
