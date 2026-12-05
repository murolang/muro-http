#include "memo_fill.h"

static int depth;

int muro_memo_filling(void) { return depth > 0; }

void muro_memo_fill_begin(void) { depth += 1; }

void muro_memo_fill_end(void) { depth -= 1; }
