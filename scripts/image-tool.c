#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
  void *library = dlopen("/Applications/UTM.app/Contents/Frameworks/qemu-img.framework/qemu-img", RTLD_NOW | RTLD_LOCAL);
  if (!library) { fprintf(stderr, "%s\n", dlerror()); return 1; }
  int (*entry)(int, char **) = dlsym(library, "main");
  if (!entry) { fprintf(stderr, "Image converter entry unavailable\n"); return 1; }
  return entry(argc, argv);
}
