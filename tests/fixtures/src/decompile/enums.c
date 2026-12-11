/* An enum from debug information (DWARF): its values printed by name where
   a value of its type is compared or stored. rsobjdump's
   tests/fixtures/decompile/enums (gcc -O2 -g). */
enum color { RED, GREEN = 5, BLUE };

enum color next(enum color c)
{
    if (c == RED)
        return GREEN;
    if (c == GREEN)
        return BLUE;
    return RED;
}

int is_blue(enum color c)
{
    return c == BLUE;
}

enum color current = GREEN;

void set_blue(void)
{
    current = BLUE;
}

int main(int argc, char **argv)
{
    (void)argv;
    set_blue();
    return next((enum color)argc) + is_blue(current);
}
