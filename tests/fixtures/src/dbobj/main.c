int api(int);
int missing_fn(void);
int main(void) { return api(1) + missing_fn(); }
