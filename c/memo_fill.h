/* One thread fills a read memo at a time. frameEnd calls back into
   the wrapped readers, and those calls must run the book instead of
   looking up a key that is not stored yet. */
#ifndef MURO_MEMO_FILL_H
#define MURO_MEMO_FILL_H

int muro_memo_filling(void);
void muro_memo_fill_begin(void);
void muro_memo_fill_end(void);

#endif
