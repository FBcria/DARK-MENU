#include "substrate.h"
void *MSHookFunction(void *symbol, void *replace, void **result) {
    (void)symbol; (void)replace; (void)result;
    return 0;
}
