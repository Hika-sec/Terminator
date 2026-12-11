#include <Windows.h>
// Terminator test victim: long-running, no window, no shims.
int main() {
    while (true) Sleep(1000);
    return 0;
}
