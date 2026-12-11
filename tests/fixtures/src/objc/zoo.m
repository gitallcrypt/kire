// zoo: Objective-C classes for the tests (no Foundation: a root class of
// its own).
__attribute__((objc_root_class))
@interface Animal { int legs; }
+ (id)alloc;
- (int)legs;
- (void)setLegs:(int)n;
@end

@interface Dog : Animal
- (const char *)sound;
@end

@interface Dog (Tricks)
- (int)fetch:(int)times;
@end

extern void *calloc(unsigned long, unsigned long);

@implementation Animal
+ (id)alloc { return 0; }
- (int)legs { return legs; }
- (void)setLegs:(int)n { legs = n; }
@end

@implementation Dog
- (const char *)sound { return "woof"; }
@end

@implementation Dog (Tricks)
- (int)fetch:(int)times { return times * [self legs]; }
@end

int main(void) { return 0; }
