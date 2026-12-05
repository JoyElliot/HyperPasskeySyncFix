#include "xdl_wrap.h"

#include <string.h>

#include "xdl.c"

void *xdl_dsym_prefix(void *handle, const char *symbol, size_t *symbol_size) {
    if (NULL == handle || NULL == symbol) return NULL;
    if (NULL != symbol_size) *symbol_size = 0;

    xdl_t *self = (xdl_t *)handle;

    xdl_ensure_symtab_loaded(self);
    if (NULL == self->symtab) return NULL;

    size_t symbol_len = strlen(symbol);
    for (size_t i = 0; i < self->symtab_cnt; i++) {
        ElfW(Sym) *sym = self->symtab + i;

        if (!XDL_SYMTAB_IS_EXPORT_SYM(sym->st_shndx)) continue;
        if (sym->st_name >= self->strtab_sz) continue;
        if (!xdl_dsym_is_match(self->strtab + sym->st_name, symbol, symbol_len) &&
            !xdl_util_starts_with(self->strtab + sym->st_name, symbol))
            continue;

        return xdl_resolve_symbol_address(self, sym, symbol_size);
    }

    return NULL;
}
