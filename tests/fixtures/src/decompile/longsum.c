/* longsum: a sum of fifty loads in one statement (bzip2's unrolled
   BZ_ITER in sendMTFValues, as MSVC builds it): the type of each side of
   the sum worked out once, not again at every level. */
struct cell { int a, b, c, d; };

int sum(struct cell *s, const unsigned char *k)
{
    int t = 0;
    t += s[k[0]].a;
    t += s[k[1]].a;
    t += s[k[2]].a;
    t += s[k[3]].a;
    t += s[k[4]].a;
    t += s[k[5]].a;
    t += s[k[6]].a;
    t += s[k[7]].a;
    t += s[k[8]].a;
    t += s[k[9]].a;
    t += s[k[10]].a;
    t += s[k[11]].a;
    t += s[k[12]].a;
    t += s[k[13]].a;
    t += s[k[14]].a;
    t += s[k[15]].a;
    t += s[k[16]].a;
    t += s[k[17]].a;
    t += s[k[18]].a;
    t += s[k[19]].a;
    t += s[k[20]].a;
    t += s[k[21]].a;
    t += s[k[22]].a;
    t += s[k[23]].a;
    t += s[k[24]].a;
    t += s[k[25]].a;
    t += s[k[26]].a;
    t += s[k[27]].a;
    t += s[k[28]].a;
    t += s[k[29]].a;
    t += s[k[30]].a;
    t += s[k[31]].a;
    t += s[k[32]].a;
    t += s[k[33]].a;
    t += s[k[34]].a;
    t += s[k[35]].a;
    t += s[k[36]].a;
    t += s[k[37]].a;
    t += s[k[38]].a;
    t += s[k[39]].a;
    t += s[k[40]].a;
    t += s[k[41]].a;
    t += s[k[42]].a;
    t += s[k[43]].a;
    t += s[k[44]].a;
    t += s[k[45]].a;
    t += s[k[46]].a;
    t += s[k[47]].a;
    t += s[k[48]].a;
    t += s[k[49]].a;
    return t;
}

int main(void) { return 0; }
