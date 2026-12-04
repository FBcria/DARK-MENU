//
//  AntiBan.mm
//  DARK — lop chong quet / chong ban cho Free Fire VN
//
//  Nguyen ly (khong dung inline hook, khong dung hardware breakpoint):
//   1. Vá con tro ham (GOT: __la_symbol_ptr / __nl_symbol_ptr / __got) trong
//      anh Mach-O cua game -> moi loi goi open/stat/fopen/getenv/ptrace/_dyld_*
//      tu UnityFramework hay dylib anti-cheat deu di qua ham cua minh.
//      Vi sao dung GOT: chi ghi vao vung DATA (khong sua __TEXT dang ky ten),
//      nen khong sinh loi chu ky, khong bat exception, khong de lai debug state
//      de anti-cheat doc qua thread_get_state.
//   2. An dylib cua minh khoi danh sach module (_dyld_image_count/name/header/
//      slide, dladdr, NSBundle allFrameworks) -> anti-cheat quet module khong thay.
//   3. An dau vet jailbreak o tang file (open/stat/access/fopen/opendir/realpath/
//      NSFileManager/NSURL) -> check Cydia, /var/jb, substrate... deu tra ENOENT.
//   4. An bien moi truong inject (DYLD_INSERT_LIBRARIES...), chan Frida
//      (connect 27042/27043, file frida), nuot PT_DENY_ATTACH, xoa P_TRACED.
//   5. Thread nen vá lai dinh ky: GOT lazy-bind co the bi dyld ghi de o lan goi
//      dau tien -> vá lai de hook khong bi "tut".
//

#import "AntiBan.h"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <pthread.h>

#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif

extern int ptrace(int request, pid_t pid, caddr_t addr, int data);

// ===========================================================================
#pragma mark - Trang thai

static bool g_installed = false;
static bool g_enabled = true;
static volatile int g_bindResolved = 0;   // so ham interpose duoc
static volatile int g_patchCount = 0;     // so o GOT da vá lan cuoi
static volatile int g_patchFail = 0;      // so o GOT khong ghi duoc (bi chan)

static char g_selfPath[1024] = {0};
static char g_selfBase[256] = {0};
static const void *g_selfHeader = NULL;

static __thread int t_bypass = 0;         // >0: code cua chinh minh, khong chan

#define AB_BYPASS_BEGIN() (t_bypass++)
#define AB_BYPASS_END()   (t_bypass--)

// ===========================================================================
#pragma mark - Loc duong dan "khong duoc thay"

// Duong dan co dinh: gap la tra ve nhu khong ton tai.
static const char *kHiddenExact[] = {
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/Filza.app",
    "/Applications/NewTerm.app",
    "/Applications/iTerm.app",
    "/Applications/Termius.app",
    "/Applications/TrollStore.app",
    "/Applications/TrollStorePersistenceHelper.app",
    "/Library/MobileSubstrate",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/TweakInject",
    "/usr/lib/libsubstrate.dylib",
    "/usr/lib/libsubstitute.dylib",
    "/usr/lib/libhooker.dylib",
    "/usr/lib/libellekit.dylib",
    "/usr/lib/libjailbreak.dylib",
    "/usr/lib/TweakInject",
    "/usr/libexec/cydia",
    "/var/jb",
    "/private/preboot",
    "/etc/apt",
    "/bin/bash",
    "/bin/sh",
    "/usr/bin/ssh",
    "/usr/sbin/sshd",
    "/usr/bin/dpkg",
    "/usr/bin/cycript",
    "/usr/bin/apt",
    "/usr/bin/apt-get",
    "/var/lib/dpkg",
    "/var/binpack",
    "/var/mobile/Library/Preferences/com.saurik.Cydia.plist",
    "/.installed_unc0ver",
    "/.installed_odyssey",
    "/.installed_trollstore",
    "/.bootstrapped",
    NULL
};

// Ten/marker: xuat hien trong duong dan la an (dylib, thu muc, file cua tool JB).
static const char *kHiddenMarkers[] = {
    "MobileSubstrate",
    "libsubstrate",
    "libsubstitute",
    "libhooker",
    "ellekit",
    "LibElleKit",
    "TweakInject",
    "tweakinject",
    "frida",
    "Frida",
    "cycript",
    "Cydia",
    "cydia",
    "Sileo",
    "sileo",
    "Zebra",
    "jailbreak",
    "jailbroken",
    "jbroot",
    "roothide",
    "RootHide",
    "Dopamine",
    "dopamine",
    "palera1n",
    "checkra1n",
    "unc0ver",
    "bakera1n",
    "Choma",
    "TrollStore",
    "trollstore",
    "libblackjack",
    "Substrate",
    NULL
};

static bool AB_IsHiddenPath(const char *path) {
    if (!path || !path[0]) return false;
    if (t_bypass > 0) return false;

    // Chinh dylib cua minh (va ban sao cung ten).
    if (g_selfPath[0] && strcmp(path, g_selfPath) == 0) return true;
    if (g_selfBase[0] && strstr(path, g_selfBase) != NULL) return true;

    for (int i = 0; kHiddenExact[i]; i++) {
        if (strcmp(path, kHiddenExact[i]) == 0) return true;
        // thu muc con cua duong dan bi an cung phai an.
        size_t n = strlen(kHiddenExact[i]);
        if (strncmp(path, kHiddenExact[i], n) == 0 &&
            (path[n] == '/' || path[n] == '\0')) return true;
    }

    for (int i = 0; kHiddenMarkers[i]; i++) {
        if (strstr(path, kHiddenMarkers[i]) != NULL) return true;
    }
    return false;
}

static bool AB_IsHiddenImage(const char *img) {
    if (!img) return true;
    if (t_bypass > 0) return false;
    if (g_selfPath[0] && strcmp(img, g_selfPath) == 0) return true;
    if (strstr(img, "/var/jb/") != NULL) return true;

    const char *base = strrchr(img, '/');
    base = base ? base + 1 : img;
    if (g_selfBase[0] && strcmp(base, g_selfBase) == 0) return true;

    static const char *kImgMarkers[] = {
        "substrate", "Substrate", "substitute", "ellekit", "ElleKit",
        "TweakInject", "libhooker", "frida", "FridaGadget", "cycript",
        "libjailbreak", "Dopamine", "roothide", "Choma", "TrollStore",
        NULL
    };
    for (int i = 0; kImgMarkers[i]; i++) {
        if (strstr(img, kImgMarkers[i]) != NULL) return true;
    }
    return false;
}

// ===========================================================================
#pragma mark - Ham goc (dlsym truoc khi vá)

typedef int      (*fn_open_t)(const char *, int, ...);
typedef int      (*fn_openat_t)(int, const char *, int, ...);
typedef FILE *   (*fn_fopen_t)(const char *, const char *);
typedef FILE *   (*fn_freopen_t)(const char *, const char *, FILE *);
typedef int      (*fn_access_t)(const char *, int);
typedef int      (*fn_stat_t)(const char *, struct stat *);
typedef int      (*fn_fstatat_t)(int, const char *, struct stat *, int);
typedef int      (*fn_statfs_t)(const char *, struct statfs *);
typedef DIR *    (*fn_opendir_t)(const char *);
typedef ssize_t  (*fn_readlink_t)(const char *, char *, size_t);
typedef char *   (*fn_realpath_t)(const char *, char *);
typedef int      (*fn_getattrlist_t)(const char *, void *, size_t, void *, unsigned long);
typedef int      (*fn_sysctl_t)(int *, u_int, void *, size_t *, void *, size_t);
typedef int      (*fn_sysctlbyname_t)(const char *, void *, size_t *, void *, size_t);
typedef char *   (*fn_getenv_t)(const char *);
typedef int      (*fn_ptrace_t)(int, pid_t, caddr_t, int);
typedef pid_t    (*fn_fork_t)(void);
typedef int      (*fn_connect_t)(int, const struct sockaddr *, socklen_t);
typedef int      (*fn_dladdr_t)(const void *, Dl_info *);
typedef void *   (*fn_dlsym_t)(void *, const char *);
typedef uint32_t (*fn_imgcount_t)(void);
typedef const char *(*fn_imgname_t)(uint32_t);
typedef const struct mach_header *(*fn_imgheader_t)(uint32_t);
typedef intptr_t (*fn_imgslide_t)(uint32_t);

static fn_open_t          o_open = NULL;
static fn_openat_t        o_openat = NULL;
static fn_fopen_t         o_fopen = NULL;
static fn_freopen_t       o_freopen = NULL;
static fn_access_t        o_access = NULL;
static fn_stat_t          o_stat = NULL;
static fn_stat_t          o_lstat = NULL;
static fn_fstatat_t       o_fstatat = NULL;
static fn_statfs_t        o_statfs = NULL;
static fn_opendir_t       o_opendir = NULL;
static fn_readlink_t      o_readlink = NULL;
static fn_realpath_t      o_realpath = NULL;
static fn_getattrlist_t   o_getattrlist = NULL;
static fn_sysctl_t        o_sysctl = NULL;
static fn_sysctlbyname_t  o_sysctlbyname = NULL;
static fn_getenv_t        o_getenv = NULL;
static fn_ptrace_t        o_ptrace = NULL;
static fn_fork_t          o_fork = NULL;
static fn_connect_t       o_connect = NULL;
static fn_dladdr_t        o_dladdr = NULL;
static fn_dlsym_t         o_dlsym = NULL;
static fn_imgcount_t      o_dyld_image_count_f = NULL;
static fn_imgname_t       o_dyld_image_name_f = NULL;
static fn_imgheader_t     o_dyld_image_header_f = NULL;
static fn_imgslide_t      o_dyld_image_slide_f = NULL;

// ===========================================================================
#pragma mark - Wrapper file

static int AB_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    if (!o_open) { errno = ENOENT; return -1; }
    return o_open(path, flags, mode);
}

static int AB_openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    if (!o_openat) { errno = ENOENT; return -1; }
    return o_openat(dirfd, path, flags, mode);
}

static FILE *AB_fopen(const char *path, const char *mode) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return NULL; }
    return o_fopen ? o_fopen(path, mode) : NULL;
}

static FILE *AB_freopen(const char *path, const char *mode, FILE *stream) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return NULL; }
    return o_freopen ? o_freopen(path, mode, stream) : NULL;
}

static int AB_access(const char *path, int mode) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_access ? o_access(path, mode) : -1;
}

static int AB_stat(const char *path, struct stat *buf) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_stat ? o_stat(path, buf) : -1;
}

static int AB_lstat(const char *path, struct stat *buf) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_lstat ? o_lstat(path, buf) : -1;
}

static int AB_fstatat(int fd, const char *path, struct stat *buf, int flag) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_fstatat ? o_fstatat(fd, path, buf, flag) : -1;
}

static int AB_statfs(const char *path, struct statfs *buf) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_statfs ? o_statfs(path, buf) : -1;
}

static DIR *AB_opendir(const char *path) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return NULL; }
    return o_opendir ? o_opendir(path) : NULL;
}

static ssize_t AB_readlink(const char *path, char *buf, size_t bufsiz) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_readlink ? o_readlink(path, buf, bufsiz) : -1;
}

static char *AB_realpath(const char *path, char *resolved) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return NULL; }
    return o_realpath ? o_realpath(path, resolved) : NULL;
}

static int AB_getattrlist(const char *path, void *attrBuf, size_t attrBufSize,
                          void *attrList, unsigned long options) {
    if (g_enabled && AB_IsHiddenPath(path)) { errno = ENOENT; return -1; }
    return o_getattrlist ? o_getattrlist(path, attrBuf, attrBufSize, attrList, options) : -1;
}

// ===========================================================================
#pragma mark - Wrapper he thong

static const char *kHiddenEnv[] = {
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
    "DYLD_IMAGE_SUFFIX",
    "DYLD_PRINT_LIBRARIES",
    "DYLD_PRINT_APIS",
    "_MSSafeMode",
    "JB_ROOT_PATH",
    "JAILBREAK",
    "FRIDA",
    NULL
};

static char *AB_getenv(const char *name) {
    if (g_enabled && name) {
        for (int i = 0; kHiddenEnv[i]; i++) {
            if (strcasecmp(name, kHiddenEnv[i]) == 0) return NULL;
        }
    }
    return o_getenv ? o_getenv(name) : NULL;
}

static int AB_ptrace(int request, pid_t pid, caddr_t addr, int data) {
    // PT_DENY_ATTACH: game goi de chan debugger -> coi nhu da thuc hien xong.
    if (g_enabled && request == PT_DENY_ATTACH) return 0;
    if (!o_ptrace) return 0;
    return o_ptrace(request, pid, addr, data);
}

// fork() thanh cong la dau hieu jailbreak -> luon tra that bai nhu may sach.
static pid_t AB_fork(void) {
    if (g_enabled) { errno = EPERM; return -1; }
    return o_fork ? o_fork() : -1;
}

static int AB_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                     void *newp, size_t newlen) {
    int r = o_sysctl ? o_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    if (g_enabled && r == 0 && oldp && name && namelen >= 3 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC &&
        (name[2] == KERN_PROC_PID || name[2] == KERN_PROC_ALL)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        size_t n = oldlenp ? *oldlenp / sizeof(struct kinfo_proc) : 0;
        for (size_t i = 0; i < n; i++) kp[i].kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}

static int AB_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                           void *newp, size_t newlen) {
    int r = o_sysctlbyname ? o_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
    if (g_enabled && r == 0 && oldp && name &&
        (strcmp(name, "kern.proc.pid") == 0 || strcmp(name, "kern.proc.all") == 0)) {
        struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
        size_t n = oldlenp ? *oldlenp / sizeof(struct kinfo_proc) : 0;
        for (size_t i = 0; i < n; i++) kp[i].kp_proc.p_flag &= ~P_TRACED;
    }
    return r;
}

static int AB_connect(int s, const struct sockaddr *addr, socklen_t len) {
    if (g_enabled && addr) {
        int port = -1;
        if (addr->sa_family == AF_INET) {
            port = ntohs(((const struct sockaddr_in *)addr)->sin_port);
        } else if (addr->sa_family == AF_INET6) {
            port = ntohs(((const struct sockaddr_in6 *)addr)->sin6_port);
        }
        // Cong mac dinh cua frida-server / frida gadget.
        if (port == 27042 || port == 27043) { errno = ECONNREFUSED; return -1; }
    }
    return o_connect ? o_connect(s, addr, len) : -1;
}

static void *AB_dlsym(void *handle, const char *symbol) {
    if (g_enabled && symbol) {
        static const char *kHideSym[] = {
            "MSHookFunction", "MSHookMessageEx", "MSHookIvar",
            "rebind_symbols", "fishhook",
            "substitute_hook_functions", "substitute_interpose_method",
            "ellekit_", "frida_agent_main", "frida_gadget",
            "cycript_", "libhooker",
            NULL
        };
        for (int i = 0; kHideSym[i]; i++) {
            if (strcmp(symbol, kHideSym[i]) == 0) return NULL;
        }
    }
    return o_dlsym ? o_dlsym(handle, symbol) : NULL;
}

static int AB_dladdr(const void *addr, Dl_info *info) {
    int r = o_dladdr ? o_dladdr(addr, info) : 0;
    if (g_enabled && r && info && info->dli_fname && AB_IsHiddenImage(info->dli_fname)) {
        memset(info, 0, sizeof(Dl_info));
        return 0;
    }
    return r;
}

// ===========================================================================
#pragma mark - An danh sach module (_dyld_*)

#define AB_MAX_IMAGES 600

static char            g_imgNames[AB_MAX_IMAGES][256];
static const struct mach_header *g_imgHeaders[AB_MAX_IMAGES];
static intptr_t        g_imgSlides[AB_MAX_IMAGES];
static uint32_t        g_imgCount = 0;
static uint32_t        g_imgRealCount = 0;
static pthread_mutex_t g_imgLock = PTHREAD_MUTEX_INITIALIZER;

static void AB_RebuildImages(void) {
    if (!o_dyld_image_count_f || !o_dyld_image_name_f) return;

    pthread_mutex_lock(&g_imgLock);
    uint32_t real = o_dyld_image_count_f();
    if (real == g_imgRealCount && g_imgCount > 0) {
        pthread_mutex_unlock(&g_imgLock);
        return;
    }
    g_imgRealCount = real;
    uint32_t n = 0;
    for (uint32_t i = 0; i < real && n < AB_MAX_IMAGES; i++) {
        const char *nm = o_dyld_image_name_f(i);
        if (!nm) continue;
        if (AB_IsHiddenImage(nm)) continue;
        strncpy(g_imgNames[n], nm, sizeof(g_imgNames[n]) - 1);
        g_imgNames[n][sizeof(g_imgNames[n]) - 1] = 0;
        g_imgHeaders[n] = o_dyld_image_header_f ? o_dyld_image_header_f(i) : NULL;
        g_imgSlides[n] = o_dyld_image_slide_f ? o_dyld_image_slide_f(i) : 0;
        n++;
    }
    g_imgCount = n;
    pthread_mutex_unlock(&g_imgLock);
}

static uint32_t AB_image_count(void) {
    AB_RebuildImages();
    return g_imgCount;
}

static const char *AB_image_name(uint32_t i) {
    AB_RebuildImages();
    if (i >= g_imgCount) return NULL;
    return g_imgNames[i];
}

static const struct mach_header *AB_image_header(uint32_t i) {
    AB_RebuildImages();
    if (i >= g_imgCount) return NULL;
    return g_imgHeaders[i];
}

static intptr_t AB_image_slide(uint32_t i) {
    AB_RebuildImages();
    if (i >= g_imgCount) return 0;
    return g_imgSlides[i];
}

// ===========================================================================
#pragma mark - Vá GOT

typedef struct {
    const char *name;
    void       *repl;
    void      **orig;
} AB_Bind;

static AB_Bind g_binds[] = {
    { "open",            (void *)AB_open,            (void **)&o_open },
    { "openat",          (void *)AB_openat,          (void **)&o_openat },
    { "fopen",           (void *)AB_fopen,           (void **)&o_fopen },
    { "freopen",         (void *)AB_freopen,         (void **)&o_freopen },
    { "access",          (void *)AB_access,          (void **)&o_access },
    { "stat",            (void *)AB_stat,            (void **)&o_stat },
    { "stat$INODE64",    (void *)AB_stat,            (void **)&o_stat },
    { "lstat",           (void *)AB_lstat,           (void **)&o_lstat },
    { "lstat$INODE64",   (void *)AB_lstat,           (void **)&o_lstat },
    { "fstatat",         (void *)AB_fstatat,         (void **)&o_fstatat },
    { "statfs",          (void *)AB_statfs,          (void **)&o_statfs },
    { "opendir",         (void *)AB_opendir,         (void **)&o_opendir },
    { "readlink",        (void *)AB_readlink,        (void **)&o_readlink },
    { "realpath",        (void *)AB_realpath,        (void **)&o_realpath },
    { "getattrlist",     (void *)AB_getattrlist,     (void **)&o_getattrlist },
    { "sysctl",          (void *)AB_sysctl,          (void **)&o_sysctl },
    { "sysctlbyname",    (void *)AB_sysctlbyname,    (void **)&o_sysctlbyname },
    { "getenv",          (void *)AB_getenv,          (void **)&o_getenv },
    { "ptrace",          (void *)AB_ptrace,          (void **)&o_ptrace },
    { "fork",            (void *)AB_fork,            (void **)&o_fork },
    { "connect",         (void *)AB_connect,         (void **)&o_connect },
    { "dladdr",          (void *)AB_dladdr,          (void **)&o_dladdr },
    { "dlsym",           (void *)AB_dlsym,           (void **)&o_dlsym },
    { "_dyld_image_count",            (void *)AB_image_count,  (void **)&o_dyld_image_count_f },
    { "_dyld_get_image_name",         (void *)AB_image_name,   (void **)&o_dyld_image_name_f },
    { "_dyld_get_image_header",       (void *)AB_image_header, (void **)&o_dyld_image_header_f },
    { "_dyld_get_image_vmaddr_slide", (void *)AB_image_slide,  (void **)&o_dyld_image_slide_f },
};

#define AB_BIND_COUNT (sizeof(g_binds) / sizeof(g_binds[0]))

static bool AB_WriteSlot(uintptr_t *slot, uintptr_t value) {
    vm_address_t page = (vm_address_t)slot & ~(vm_page_size - 1);
    size_t len = ((vm_address_t)slot + sizeof(uintptr_t)) - page;
    kern_return_t kr = vm_protect(mach_task_self(), page, len, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return false;
    *slot = value;
    return true;
}

static int AB_PatchImage(const struct mach_header_64 *mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    if (g_selfHeader && (const void *)mh == g_selfHeader) return 0;

    const uint8_t *base = (const uint8_t *)mh;
    const uint8_t *p = base + sizeof(struct mach_header_64);
    int patched = 0;

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(struct load_command)) break;

        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *sect = (const struct section_64 *)(seg + 1);

            for (uint32_t j = 0; j < seg->nsects; j++, sect++) {
                const char *sn = sect->sectname;
                if (strcmp(sn, "__la_symbol_ptr") != 0 &&
                    strcmp(sn, "__nl_symbol_ptr") != 0 &&
                    strcmp(sn, "__got")           != 0 &&
                    strcmp(sn, "__auth_got")      != 0) continue;

                uintptr_t start = (uintptr_t)base + sect->offset;
                size_t cnt = sect->size / sizeof(uintptr_t);

                for (size_t k = 0; k < cnt; k++) {
                    uintptr_t *slot = (uintptr_t *)(start + k * sizeof(uintptr_t));
                    uintptr_t v = *slot;
                    uintptr_t masked = v & 0x00007FFFFFFFFFFFULL;

                    for (size_t b = 0; b < AB_BIND_COUNT; b++) {
                        void *orig = *g_binds[b].orig;
                        if (!orig || !g_binds[b].repl) continue;
                        uintptr_t target = (uintptr_t)orig & 0x00007FFFFFFFFFFFULL;
                        if (masked == target) {
                            if (AB_WriteSlot(slot, (uintptr_t)g_binds[b].repl)) patched++;
                            else g_patchFail++;
                            break;
                        }
                    }
                }
            }
        }
        p += lc->cmdsize;
    }
    return patched;
}

static int AB_PatchAllImages(void) {
    if (!o_dyld_image_count_f || !o_dyld_image_name_f) return 0;
    int total = 0;
    g_patchFail = 0;
    uint32_t n = o_dyld_image_count_f();

    for (uint32_t i = 0; i < n; i++) {
        const char *nm = o_dyld_image_name_f(i);
        if (!nm) continue;

        // Khong dung vao thu vien he thong (khong can va de tranh rui ro).
        if (strncmp(nm, "/usr/lib/", 9) == 0) continue;
        if (strncmp(nm, "/System/", 8) == 0) continue;
        if (g_selfPath[0] && strcmp(nm, g_selfPath) == 0) continue;

        const struct mach_header *mh = o_dyld_image_header_f ? o_dyld_image_header_f(i) : NULL;
        if (!mh) continue;
        total += AB_PatchImage((const struct mach_header_64 *)mh);
    }
    g_patchCount = total;
    return total;
}

static void AB_ImageAdded(const struct mach_header *mh, intptr_t slide) {
    if (!g_enabled || !mh) return;
    AB_PatchImage((const struct mach_header_64 *)mh);
}

// ===========================================================================
#pragma mark - Swizzle ObjC

static IMP AB_Swizzle(Class cls, SEL sel, IMP imp) {
    if (!cls || !sel || !imp) return NULL;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NULL;
    IMP old = method_getImplementation(m);
    method_setImplementation(m, imp);
    return old;
}

static IMP o_ns_fileExists = NULL;
static IMP o_ns_fileExistsIsDir = NULL;
static IMP o_ns_contentsOfDir = NULL;
static IMP o_ns_subpathsOfDir = NULL;
static IMP o_ns_attributes = NULL;
static IMP o_ns_isReadable = NULL;
static IMP o_ns_isExecutable = NULL;
static IMP o_ns_destinationOfSymlink = NULL;
static IMP o_url_isReachable = NULL;
static IMP o_app_canOpenURL = NULL;
static IMP o_bundle_allFrameworks = NULL;
static IMP o_bundle_allBundles = NULL;
static IMP o_pi_environment = NULL;
static IMP o_jb_isJailbroken = NULL;

static BOOL AB_ns_fileExists(NSFileManager *self, SEL _cmd, NSString *path) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) return NO;
    return ((BOOL (*)(id, SEL, NSString *))o_ns_fileExists)(self, _cmd, path);
}

static BOOL AB_ns_fileExistsIsDir(NSFileManager *self, SEL _cmd, NSString *path, BOOL *isDir) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString *, BOOL *))o_ns_fileExistsIsDir)(self, _cmd, path, isDir);
}

static NSArray *AB_ns_contentsOfDir(NSFileManager *self, SEL _cmd, NSString *path, NSError **err) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray *arr = ((NSArray *(*)(id, SEL, NSString *, NSError **))o_ns_contentsOfDir)(self, _cmd, path, err);
    if (!g_enabled || arr.count == 0) return arr;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:arr.count];
    for (NSString *name in arr) {
        if ([name isKindOfClass:[NSString class]] && AB_IsHiddenPath(name.fileSystemRepresentation)) continue;
        [out addObject:name];
    }
    return out;
}

static NSArray *AB_ns_subpathsOfDir(NSFileManager *self, SEL _cmd, NSString *path, NSError **err) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray *arr = ((NSArray *(*)(id, SEL, NSString *, NSError **))o_ns_subpathsOfDir)(self, _cmd, path, err);
    if (!g_enabled || arr.count == 0) return arr;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:arr.count];
    for (NSString *name in arr) {
        if ([name isKindOfClass:[NSString class]] && AB_IsHiddenPath(name.fileSystemRepresentation)) continue;
        [out addObject:name];
    }
    return out;
}

static NSDictionary *AB_ns_attributes(NSFileManager *self, SEL _cmd, NSString *path, NSError **err) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    return ((NSDictionary *(*)(id, SEL, NSString *, NSError **))o_ns_attributes)(self, _cmd, path, err);
}

static BOOL AB_ns_isReadable(NSFileManager *self, SEL _cmd, NSString *path) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) return NO;
    return ((BOOL (*)(id, SEL, NSString *))o_ns_isReadable)(self, _cmd, path);
}

static BOOL AB_ns_isExecutable(NSFileManager *self, SEL _cmd, NSString *path) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) return NO;
    return ((BOOL (*)(id, SEL, NSString *))o_ns_isExecutable)(self, _cmd, path);
}

static NSString *AB_ns_destinationOfSymlink(NSFileManager *self, SEL _cmd, NSString *path, NSError **err) {
    if (g_enabled && AB_IsHiddenPath(path.fileSystemRepresentation)) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return nil;
    }
    return ((NSString *(*)(id, SEL, NSString *, NSError **))o_ns_destinationOfSymlink)(self, _cmd, path, err);
}

static BOOL AB_url_isReachable(NSURL *self, SEL _cmd, NSError **err) {
    if (g_enabled && AB_IsHiddenPath(self.path.fileSystemRepresentation)) {
        if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileNoSuchFileError userInfo:nil];
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSError **))o_url_isReachable)(self, _cmd, err);
}

static BOOL AB_app_canOpenURL(UIApplication *self, SEL _cmd, NSURL *url) {
    if (g_enabled && url) {
        NSString *scheme = url.scheme.lowercaseString;
        static NSArray<NSString *> *kHideSchemes = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            kHideSchemes = @[@"cydia", @"sileo", @"zbra", @"zebra", @"filza",
                             @"undecimus", @"activator", @"newterm", @"frida",
                             @"cycript", @"trollstore"];
        });
        if (scheme && [kHideSchemes containsObject:scheme]) return NO;
    }
    return ((BOOL (*)(id, SEL, NSURL *))o_app_canOpenURL)(self, _cmd, url);
}

static NSArray *AB_bundle_allFrameworks(id self, SEL _cmd) {
    NSArray *all = ((NSArray *(*)(id, SEL))o_bundle_allFrameworks)(self, _cmd);
    if (!g_enabled || all.count == 0) return all;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:all.count];
    for (NSBundle *b in all) {
        NSString *p = b.executablePath;
        if (p && AB_IsHiddenImage(p.fileSystemRepresentation)) continue;
        [out addObject:b];
    }
    return out;
}

static NSArray *AB_bundle_allBundles(id self, SEL _cmd) {
    NSArray *all = ((NSArray *(*)(id, SEL))o_bundle_allBundles)(self, _cmd);
    if (!g_enabled || all.count == 0) return all;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:all.count];
    for (NSBundle *b in all) {
        NSString *p = b.executablePath;
        if (p && AB_IsHiddenImage(p.fileSystemRepresentation)) continue;
        [out addObject:b];
    }
    return out;
}

static NSDictionary *AB_pi_environment(NSProcessInfo *self, SEL _cmd) {
    NSDictionary *env = ((NSDictionary *(*)(id, SEL))o_pi_environment)(self, _cmd);
    if (!g_enabled || env.count == 0) return env;
    NSMutableDictionary *out = [env mutableCopy];
    for (NSString *k in env) {
        for (int i = 0; kHiddenEnv[i]; i++) {
            if ([k caseInsensitiveCompare:@(kHiddenEnv[i])] == NSOrderedSame) {
                [out removeObjectForKey:k];
                break;
            }
        }
    }
    return out;
}

static BOOL AB_jb_isJailbroken(id self, SEL _cmd) {
    return NO;
}

static void AB_InstallSwizzles(void) {
    Class fm = [NSFileManager class];
    o_ns_fileExists       = AB_Swizzle(fm, @selector(fileExistsAtPath:), (IMP)AB_ns_fileExists);
    o_ns_fileExistsIsDir  = AB_Swizzle(fm, @selector(fileExistsAtPath:isDirectory:), (IMP)AB_ns_fileExistsIsDir);
    o_ns_contentsOfDir    = AB_Swizzle(fm, @selector(contentsOfDirectoryAtPath:error:), (IMP)AB_ns_contentsOfDir);
    o_ns_subpathsOfDir    = AB_Swizzle(fm, @selector(subpathsOfDirectoryAtPath:error:), (IMP)AB_ns_subpathsOfDir);
    o_ns_attributes       = AB_Swizzle(fm, @selector(attributesOfItemAtPath:error:), (IMP)AB_ns_attributes);
    o_ns_isReadable       = AB_Swizzle(fm, @selector(isReadableFileAtPath:), (IMP)AB_ns_isReadable);
    o_ns_isExecutable     = AB_Swizzle(fm, @selector(isExecutableFileAtPath:), (IMP)AB_ns_isExecutable);
    o_ns_destinationOfSymlink = AB_Swizzle(fm, @selector(destinationOfSymbolicLinkAtPath:error:), (IMP)AB_ns_destinationOfSymlink);

    o_url_isReachable = AB_Swizzle([NSURL class], @selector(checkResourceIsReachableAndReturnError:), (IMP)AB_url_isReachable);
    o_app_canOpenURL  = AB_Swizzle([UIApplication class], @selector(canOpenURL:), (IMP)AB_app_canOpenURL);

    o_bundle_allFrameworks = AB_Swizzle(object_getClass([NSBundle class]), @selector(allFrameworks), (IMP)AB_bundle_allFrameworks);
    o_bundle_allBundles    = AB_Swizzle(object_getClass([NSBundle class]), @selector(allBundles), (IMP)AB_bundle_allBundles);

    o_pi_environment = AB_Swizzle([NSProcessInfo class], @selector(environment), (IMP)AB_pi_environment);

    // Lop jailbreak detection di kem project: luon tra NO.
    Class jb = objc_getClass("DTTJailbreakDetection");
    if (jb) {
        Method m = class_getClassMethod(jb, @selector(isJailbroken));
        if (m) {
            o_jb_isJailbroken = method_getImplementation(m);
            method_setImplementation(m, (IMP)AB_jb_isJailbroken);
        }
    }
}

// ===========================================================================
#pragma mark - Cai dat / vong lam moi

static void AB_ResolveOriginals(void) {
    int n = 0;
    for (size_t i = 0; i < AB_BIND_COUNT; i++) {
        void *p = dlsym(RTLD_DEFAULT, g_binds[i].name);
        if (p) {
            *g_binds[i].orig = p;
            n++;
        }
    }
    // Cac ten alias co the khong ton tai -> dung chung ham goc.
    if (o_stat == NULL)  { o_stat  = (fn_stat_t)(void *)dlsym(RTLD_DEFAULT, "stat$INODE64"); }
    if (o_lstat == NULL) { o_lstat = (fn_stat_t)(void *)dlsym(RTLD_DEFAULT, "lstat$INODE64"); }
    if (o_ptrace == NULL) { o_ptrace = (fn_ptrace_t)(void *)dlsym(RTLD_DEFAULT, "ptrace"); }
    if (o_fork == NULL)   { o_fork   = (fn_fork_t)(void *)dlsym(RTLD_DEFAULT, "fork"); }
    g_bindResolved = n;
}

static void *AB_RefreshThread(void *arg) {
    (void)arg;
    for (int tick = 0; ; tick++) {
        // 40 vong dau: 1s/lan (bat lazy-bind), sau do 5s/lan.
        sleep(tick < 40 ? 1 : 5);
        if (!g_enabled) continue;

        AB_BYPASS_BEGIN();
        AB_PatchAllImages();
        if (o_dyld_image_count_f) {
            uint32_t real = o_dyld_image_count_f();
            if (real != g_imgRealCount) AB_RebuildImages();
        }
        AB_BYPASS_END();
    }
    return NULL;
}

void AntiBanInstall(void) {
    if (g_installed) return;
    g_installed = true;

    // Ten + duong dan cua chinh dylib nay.
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr((const void *)&AntiBanInstall, &info) && info.dli_fname) {
        g_selfHeader = info.dli_fbase;
        strncpy(g_selfPath, info.dli_fname, sizeof(g_selfPath) - 1);
        const char *b = strrchr(info.dli_fname, '/');
        b = b ? b + 1 : info.dli_fname;
        strncpy(g_selfBase, b, sizeof(g_selfBase) - 1);
    }
    if (g_selfBase[0] == 0) strncpy(g_selfBase, "DARK.dylib", sizeof(g_selfBase) - 1);

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud objectForKey:@"ab_enabled"] != nil) g_enabled = [ud boolForKey:@"ab_enabled"];

    AB_ResolveOriginals();
    AB_InstallSwizzles();

    // An ngay tu dau: snapshot danh sach module truoc khi vá.
    AB_RebuildImages();

    AB_PatchAllImages();
    _dyld_register_func_for_add_image(AB_ImageAdded);

    pthread_t th;
    if (pthread_create(&th, NULL, AB_RefreshThread, NULL) == 0) pthread_detach(th);

    NSLog(@"[DARK][AntiBan] %@ | self=%@ | hooks=%d patches=%d blocked=%d",
          g_enabled ? @"ON" : @"OFF", @(g_selfBase), g_bindResolved, g_patchCount, g_patchFail);
}

void AntiBanSetEnabled(BOOL on) {
    g_enabled = on ? true : false;
    [[NSUserDefaults standardUserDefaults] setBool:on forKey:@"ab_enabled"];
    [[NSUserDefaults standardUserDefaults] synchronize];
    if (g_enabled) {
        AB_BYPASS_BEGIN();
        AB_PatchAllImages();
        AB_BYPASS_END();
    }
}

BOOL AntiBanIsEnabled(void) { return g_enabled ? YES : NO; }
int  AntiBanHookCount(void) { return g_bindResolved; }
int  AntiBanPatchCount(void) { return g_patchCount; }

NSString *AntiBanStatusText(void) {
    if (g_patchFail > 0) {
        return [NSString stringWithFormat:@"%@ · %d hooks · %d patches · %d blocked",
                g_enabled ? @"ON" : @"OFF", g_bindResolved, g_patchCount, g_patchFail];
    }
    return [NSString stringWithFormat:@"%@ · %d hooks · %d patches",
            g_enabled ? @"ON" : @"OFF", g_bindResolved, g_patchCount];
}

// Constructor: chay ngay khi dylib duoc nap, truoc ca UI.
__attribute__((constructor(101))) static void AntiBanCtor(void) {
    @autoreleasepool {
        AntiBanInstall();
    }
}
