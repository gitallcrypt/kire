struct node;
volatile long total;
void seen(struct node *n, int k) { total += (long)n + k; }
int main(void) { return 0; }
