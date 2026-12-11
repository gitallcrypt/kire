#include <stdio.h>
#include <string.h>
int counter = 5;
static int scount;
const char *msg = "hi";
static int helper(int x) { return x * 3 + counter; }
int main(int argc, char **argv) {
  scount += helper(argc);
  printf("hello %d %s\n", scount, msg);
  if (argc > 2) puts(argv[1]);
  return (int)strlen(argv[0]);
}
