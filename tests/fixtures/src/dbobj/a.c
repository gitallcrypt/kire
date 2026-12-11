int helper(int x);
extern int counter;
int api(int x) { return helper(x) + counter; }
