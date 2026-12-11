static int data[16]; int g = 7;
int add(int a, int b) { return a + b * g; }
void _start(void) { for (int i = 0; i < 16; i++) data[i] = add(i, data[(i+1)&15]); __asm__ volatile("int $0x80"); for(;;); }
