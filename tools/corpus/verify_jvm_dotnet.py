#!/usr/bin/env python3
"""Round-trip compile -> decompile -> recompile -> run verification for Kire's
Java (JVM) and C# (.NET) decompilers.
"""

import argparse
import collections
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def find_kire_binary():
    exe = "kire.exe" if os.name == "nt" else "kire"
    for profile in ("debug", "release"):
        cand = os.path.join(ROOT, "target", profile, exe)
        if os.path.isfile(cand):
            return cand
    return os.path.join(ROOT, "target", "debug", exe)


KIRE = find_kire_binary()

# ---------------------------------------------------------------------------
# Java test cases (each is a single public class printing deterministic lines)
# ---------------------------------------------------------------------------

JAVA_CASES = [
    ("01_ControlFlow", True, r"""
public class Test01 {
    static int classify(int x) {
        if (x < 0) {
            return -1;
        } else if (x == 0) {
            return 0;
        } else if (x > 10 && x < 20 || x == 42) {
            return 2;
        } else {
            return 1;
        }
    }

    static int loops(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) {
            if (i % 3 == 0) continue;
            if (i > 12) break;
            sum += i;
        }
        int w = n;
        while (w > 0) {
            sum += (w % 2 == 0) ? w : -w;
            w--;
        }
        int d = 0;
        do {
            d++;
            sum += d;
        } while (d < 4);
        return sum;
    }

    static int labeledBreak() {
        int total = 0;
        outer:
        for (int i = 0; i < 5; i++) {
            for (int j = 0; j < 5; j++) {
                if (i == 2 && j == 3) break outer;
                total += i * 10 + j;
            }
        }
        return total;
    }

    public static void main(String[] args) {
        System.out.println(classify(-5) + "," + classify(0) + "," + classify(15) + "," + classify(42) + "," + classify(99));
        System.out.println(loops(15));
        System.out.println(labeledBreak());
    }
}
"""),
    ("02_Switches", True, r"""
public class Test02 {
    static int dense(int x) {
        switch (x) {
            case 0: return 10;
            case 1: return 20;
            case 2:
            case 3: return 35;
            case 4: return 40;
            default: return -1;
        }
    }

    static int sparse(int x) {
        switch (x) {
            case 10: return 1;
            case 1000: return 2;
            case -500: return 3;
            case 99999: return 4;
            default: return 0;
        }
    }

    static int byString(String s) {
        switch (s) {
            case "alpha": return 1;
            case "beta": return 2;
            case "gamma": return 3;
            default: return -1;
        }
    }

    public static void main(String[] args) {
        for (int i = 0; i <= 5; i++) System.out.print(dense(i) + " ");
        System.out.println();
        int[] xs = {10, 1000, -500, 99999, 7};
        for (int x : xs) System.out.print(sparse(x) + " ");
        System.out.println();
        String[] ss = {"alpha", "beta", "gamma", "delta"};
        for (String s : ss) System.out.print(byString(s) + " ");
        System.out.println();
    }
}
"""),
    ("03_ArraysAndLoops", True, r"""
import java.util.ArrayList;
import java.util.List;

public class Test03 {
    static int sum2D(int[][] grid) {
        int s = 0;
        for (int[] row : grid) {
            for (int v : row) {
                s += v;
            }
        }
        return s;
    }

    static String joinList(List<String> items) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (String it : items) {
            if (!first) sb.append('|');
            sb.append(it);
            first = false;
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        int[][] m = new int[][] { {1, 2, 3}, {4, 5}, {6} };
        System.out.println(sum2D(m));
        byte[] bs = new byte[] { 10, -20, 30 };
        double[] ds = new double[] { 1.5, 2.25, 3.5 };
        boolean[] fl = new boolean[] { true, false, true };
        int bi = 0;
        for (byte b : bs) bi += b;
        double di = 0;
        for (double d : ds) di += d;
        int ti = 0;
        for (boolean f : fl) if (f) ti++;
        System.out.println(bi + "," + di + "," + ti);
        List<String> list = new ArrayList<>();
        list.add("one");
        list.add("two");
        list.add("three");
        System.out.println(joinList(list));
    }
}
"""),
    ("04_PrimitivesAndCasts", True, r"""
public class Test04 {
    static boolean isEvenAndPos(int x) {
        return x > 0 && (x & 1) == 0;
    }

    static boolean negate(boolean b) {
        return !b;
    }

    static char shiftChar(char c, int d) {
        return (char) (c + d);
    }

    static long bitOps(long a, long b) {
        return ((a ^ b) << 3) | ((a & 0xFFL) >>> 1);
    }

    static String checkObj(Object o) {
        if (o instanceof Integer) {
            return "int:" + (((Integer) o).intValue() * 2);
        } else if (o instanceof Boolean) {
            return "bool:" + !((Boolean) o).booleanValue();
        } else if (o instanceof String) {
            return "str:" + ((String) o).length();
        }
        return "other";
    }

    public static void main(String[] args) {
        System.out.println(isEvenAndPos(4) + "," + isEvenAndPos(3) + "," + isEvenAndPos(-2));
        System.out.println(negate(true) + "," + negate(false));
        System.out.println(shiftChar('a', 3) + "," + shiftChar('0', 5));
        System.out.println(bitOps(0x123456789AL, 0x0F0F0F0F0FL));
        byte b = (byte) 200;
        short s = (short) (b * 3);
        float f = 1.5f + (float) s;
        double d = f / 2.0;
        System.out.println(b + "," + s + "," + d);
        System.out.println(checkObj(Integer.valueOf(21)) + "|" + checkObj(Boolean.TRUE) + "|" + checkObj("hello") + "|" + checkObj(null));
    }
}
"""),
    ("05_Exceptions", True, r"""
public class Test05 {
    static class Res implements AutoCloseable {
        final String name;
        final StringBuilder log;
        Res(String name, StringBuilder log) {
            this.name = name;
            this.log = log;
            log.append("open:" + name + ";");
        }
        public void close() {
            log.append("close:" + name + ";");
        }
    }

    static int safeDiv(int a, int b) {
        int res = -999;
        try {
            res = a / b;
        } catch (ArithmeticException e) {
            res = -1;
        } finally {
            res += 100;
        }
        return res;
    }

    static String multiCatch(int mode) {
        try {
            if (mode == 0) {
                int[] a = new int[1];
                return "" + a[5];
            } else if (mode == 1) {
                String s = null;
                return "" + s.length();
            }
            return "ok";
        } catch (ArrayIndexOutOfBoundsException | NullPointerException e) {
            return "caught:" + e.getClass().getSimpleName();
        }
    }

    public static void main(String[] args) {
        System.out.println(safeDiv(20, 4) + "," + safeDiv(20, 0));
        System.out.println(multiCatch(0) + "|" + multiCatch(1) + "|" + multiCatch(2));
        StringBuilder log = new StringBuilder();
        try (Res r = new Res("db", log)) {
            log.append("use:" + r.name + ";");
        }
        System.out.println(log.toString());
    }
}
"""),
    ("06_ObjectsAndInheritance", True, r"""
public class Test06 {
    interface Greeter {
        String greet(String who);
    }

    static abstract class Base implements Greeter {
        protected final String prefix;
        Base(String prefix) {
            this.prefix = prefix;
        }
        public abstract String suffix();
        public String greet(String who) {
            return prefix + " " + who + suffix();
        }
    }

    static class Friendly extends Base {
        private int count;
        Friendly() {
            this("Hello");
        }
        Friendly(String prefix) {
            super(prefix);
            this.count = 0;
        }
        public String suffix() {
            count++;
            return " #" + count;
        }
    }

    static final int STATIC_VAL;
    static {
        int v = 1;
        for (int i = 1; i <= 5; i++) v *= i;
        STATIC_VAL = v;
    }

    public static void main(String[] args) {
        Greeter g = new Friendly();
        System.out.println(g.greet("Ada"));
        System.out.println(g.greet("Bob"));
        Greeter anon = new Greeter() {
            public String greet(String who) {
                return "Hi, " + who + "!";
            }
        };
        System.out.println(anon.greet("Eve"));
        System.out.println(STATIC_VAL);
    }
}
"""),
    ("07_EnumsAndStrings", True, r"""
public class Test07 {
    enum Color {
        RED(1, "r"),
        GREEN(2, "g"),
        BLUE(4, "b");

        final int mask;
        final String code;
        Color(int mask, String code) {
            this.mask = mask;
            this.code = code;
        }
        String label() {
            return name() + ":" + code + "=" + mask;
        }
    }

    static String describe(Color c) {
        switch (c) {
            case RED: return "warm";
            case GREEN: return "mid";
            case BLUE: return "cool";
            default: return "?";
        }
    }

    public static void main(String[] args) {
        int total = 0;
        for (Color c : Color.values()) {
            total += c.mask;
            System.out.println(c.label() + " -> " + describe(c));
        }
        System.out.println("sum=" + total + " ok=" + (total == 7) + " ch=" + 'Z');
    }
}
"""),
    ("08_LambdasAndGenerics", True, r"""
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;

public class Test08 {
    static class Box<T> {
        private T value;
        Box(T value) { this.value = value; }
        T get() { return value; }
        <R> Box<R> map(Function<T, R> fn) { return new Box<>(fn.apply(value)); }
    }

    static int sumAll(int... nums) {
        int s = 0;
        for (int n : nums) s += n;
        return s;
    }

    public static void main(String[] args) {
        List<Integer> nums = Arrays.asList(1, 2, 3, 4, 5, 6);
        int factor = 10;
        List<Integer> out = nums.stream()
            .filter(x -> x % 2 == 0)
            .map(x -> x * factor)
            .collect(Collectors.toList());
        System.out.println(out);
        Box<String> b = new Box<>("hello").map(String::toUpperCase);
        System.out.println(b.get());
        System.out.println(sumAll(3, 5, 7, 9));
    }
}
"""),
    ("09_Algorithms", True, r"""
public class Test09 {
    static int crc32(byte[] data) {
        int crc = 0xFFFFFFFF;
        for (byte b : data) {
            crc ^= (b & 0xFF);
            for (int k = 0; k < 8; k++) {
                if ((crc & 1) != 0) {
                    crc = (crc >>> 1) ^ 0xEDB88320;
                } else {
                    crc >>>= 1;
                }
            }
        }
        return ~crc;
    }

    static void quicksort(int[] a, int lo, int hi) {
        if (lo >= hi) return;
        int pivot = a[(lo + hi) >>> 1];
        int i = lo, j = hi;
        while (i <= j) {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i <= j) {
                int tmp = a[i];
                a[i] = a[j];
                a[j] = tmp;
                i++;
                j--;
            }
        }
        if (lo < j) quicksort(a, lo, j);
        if (i < hi) quicksort(a, i, hi);
    }

    static int bsearch(int[] a, int target) {
        int lo = 0, hi = a.length - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (a[mid] == target) return mid;
            if (a[mid] < target) lo = mid + 1;
            else hi = mid - 1;
        }
        return -1;
    }

    public static void main(String[] args) {
        System.out.printf("%08x%n", crc32("123456789".getBytes()));
        int[] a = new int[] { 9, 3, 7, 1, 8, 2, 6, 4, 5, 0 };
        quicksort(a, 0, a.length - 1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < a.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(a[i]);
        }
        System.out.println(sb.toString());
        System.out.println(bsearch(a, 7) + "," + bsearch(a, 42));
    }
}
"""),
    ("10_ModernJavaRecords", False, r"""
public class Test10 {
    record Point(int x, int y) {
        int distSq() {
            return x * x + y * y;
        }
    }

    static synchronized int syncAdd(int a, int b) {
        return a + b;
    }

    static int syncBlock(Object lock, int x) {
        synchronized (lock) {
            return x * 3 + 1;
        }
    }

    public static void main(String[] args) {
        Point p1 = new Point(3, 4);
        Point p2 = new Point(3, 4);
        System.out.println(p1 + " eq=" + p1.equals(p2) + " d2=" + p1.distSq());
        System.out.println(syncAdd(10, 25) + "," + syncBlock(new Object(), 7));
    }
}
"""),
]

# ---------------------------------------------------------------------------
# C# test cases (each is a standalone Program.cs printing deterministic lines)
# ---------------------------------------------------------------------------

CSHARP_CASES = [
    ("01_ControlFlow", r"""
using System;

public class Program
{
    static int Classify(int x)
    {
        if (x < 0) return -1;
        else if (x == 0) return 0;
        else if ((x > 10 && x < 20) || x == 42) return 2;
        else return 1;
    }

    static int Loops(int n)
    {
        int sum = 0;
        for (int i = 0; i < n; i++)
        {
            if (i % 3 == 0) continue;
            if (i > 12) break;
            sum += i;
        }
        int w = n;
        while (w > 0)
        {
            sum += (w % 2 == 0) ? w : -w;
            w--;
        }
        int d = 0;
        do
        {
            d++;
            sum += d;
        } while (d < 4);
        return sum;
    }

    static int SwitchInt(int x)
    {
        switch (x)
        {
            case 0: return 10;
            case 1: return 20;
            case 2:
            case 3: return 35;
            default: return -1;
        }
    }

    static int SwitchStr(string s)
    {
        switch (s)
        {
            case "alpha": return 1;
            case "beta": return 2;
            case "gamma": return 3;
            default: return 0;
        }
    }

    public static void Main()
    {
        Console.WriteLine($"{Classify(-5)},{Classify(0)},{Classify(15)},{Classify(42)},{Classify(99)}");
        Console.WriteLine(Loops(15));
        Console.WriteLine($"{SwitchInt(0)},{SwitchInt(2)},{SwitchInt(3)},{SwitchInt(9)}");
        Console.WriteLine($"{SwitchStr("alpha")},{SwitchStr("gamma")},{SwitchStr("z")}");
    }
}
"""),
    ("02_ArraysAndCollections", r"""
using System;
using System.Collections.Generic;
using System.Text;

public class Program
{
    static int SumJagged(int[][] grid)
    {
        int s = 0;
        foreach (int[] row in grid)
            foreach (int v in row)
                s += v;
        return s;
    }

    static string JoinList(List<string> items)
    {
        var sb = new StringBuilder();
        bool first = true;
        foreach (string it in items)
        {
            if (!first) sb.Append('|');
            sb.Append(it);
            first = false;
        }
        return sb.ToString();
    }

    public static void Main()
    {
        int[][] m = new int[][] { new[] { 1, 2, 3 }, new[] { 4, 5 }, new[] { 6 } };
        Console.WriteLine(SumJagged(m));
        var list = new List<string> { "one", "two", "three" };
        Console.WriteLine(JoinList(list));
        var dict = new Dictionary<string, int> { ["a"] = 10, ["b"] = 20 };
        dict["c"] = 30;
        int dsum = 0;
        foreach (var kv in dict)
            dsum += kv.Value;
        Console.WriteLine(dsum);
    }
}
"""),
    ("03_PrimitivesAndOperators", r"""
using System;

public class Program
{
    static bool IsEvenPos(int x) => x > 0 && (x & 1) == 0;

    static ulong BitMix(ulong a, ulong b) => ((a ^ b) << 3) | ((a & 0xFFUL) >> 1);

    static string InspectObj(object o)
    {
        if (o is int iv) return "int:" + (iv * 2);
        if (o is bool bv) return "bool:" + (!bv);
        string s = o as string;
        if (s != null) return "str:" + s.Length;
        return "other";
    }

    static int NullOps(int? a, string s)
    {
        int v = a ?? 7;
        int len = s?.Length ?? -1;
        return v * 10 + len;
    }

    public static void Main()
    {
        Console.WriteLine($"{IsEvenPos(4)},{IsEvenPos(3)},{IsEvenPos(-2)}");
        Console.WriteLine(BitMix(0x123456789AUL, 0x0F0F0F0F0FUL));
        byte b = 200;
        sbyte sb = unchecked((sbyte)b);
        double d = (b + sb) / 2.0;
        Console.WriteLine($"{b},{sb},{d}");
        Console.WriteLine($"{InspectObj(21)}|{InspectObj(true)}|{InspectObj("hello")}|{InspectObj(null)}");
        Console.WriteLine($"{NullOps(null, null)},{NullOps(5, "abcd")}");
    }
}
"""),
    ("04_ExceptionsAndUsing", r"""
using System;
using System.Text;

public class Res : IDisposable
{
    public string Name;
    private StringBuilder _log;
    public Res(string name, StringBuilder log)
    {
        Name = name;
        _log = log;
        _log.Append("open:" + name + ";");
    }
    public void Dispose()
    {
        _log.Append("close:" + Name + ";");
    }
}

public class Program
{
    static int SafeDiv(int a, int b)
    {
        int res = -999;
        try
        {
            res = a / b;
        }
        catch (DivideByZeroException)
        {
            res = -1;
        }
        finally
        {
            res += 100;
        }
        return res;
    }

    static int LockAdd(object gate, int x)
    {
        lock (gate)
        {
            return x * 3 + 1;
        }
    }

    public static void Main()
    {
        Console.WriteLine($"{SafeDiv(20, 4)},{SafeDiv(20, 0)}");
        var log = new StringBuilder();
        using (var r = new Res("db", log))
        {
            log.Append("use:" + r.Name + ";");
        }
        Console.WriteLine(log.ToString());
        Console.WriteLine(LockAdd(new object(), 7));
    }
}
"""),
    ("05_ClassesStructsEnums", r"""
using System;

public enum Color { Red = 1, Green = 2, Blue = 4 }

public struct Vec2
{
    public int X;
    public int Y;
    public Vec2(int x, int y) { X = x; Y = y; }
    public int Dot(Vec2 o) => X * o.X + Y * o.Y;
}

public interface IGreeter
{
    string Greet(string who);
}

public abstract class BaseGreeter : IGreeter
{
    public string Prefix { get; }
    protected BaseGreeter(string prefix) { Prefix = prefix; }
    public abstract string Suffix();
    public string Greet(string who) => Prefix + " " + who + Suffix();
}

public class Friendly : BaseGreeter
{
    public int Count { get; private set; }
    public Friendly(string prefix) : base(prefix) { }
    public override string Suffix()
    {
        Count++;
        return " #" + Count;
    }
}

public class Program
{
    static void Bump(ref int x, out int doubled, params int[] extra)
    {
        x += 5;
        int sum = x;
        foreach (int e in extra) sum += e;
        doubled = sum * 2;
    }

    public static void Main()
    {
        var v = new Vec2(3, 4);
        Console.WriteLine(v.Dot(new Vec2(2, 5)));
        IGreeter g = new Friendly("Hello");
        Console.WriteLine(g.Greet("Ada"));
        Console.WriteLine(g.Greet("Bob"));
        int a = 10;
        Bump(ref a, out int d, 1, 2, 3);
        Console.WriteLine($"{a},{d},{(int)Color.Blue}");
    }
}
"""),
    ("06_StringsAndChars", r"""
using System;

public class Program
{
    static string Escape(string s)
    {
        string r = "";
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '\n') r += "\\n";
            else if (c == '\t') r += "\\t";
            else if (c == '"') r += "\\\"";
            else r += c;
        }
        return r;
    }

    public static void Main()
    {
        string raw = "a\tb\n\"c\"";
        Console.WriteLine(Escape(raw));
        int n = 42;
        Console.WriteLine($"val={n:X} ok={n == 42}");
    }
}
"""),
    ("07_LambdasAndLinq", r"""
using System;
using System.Collections.Generic;
using System.Linq;

public class Program
{
    public static void Main()
    {
        var nums = new List<int> { 1, 2, 3, 4, 5, 6 };
        int factor = 10;
        var res = nums.Where(x => x % 2 == 0).Select(x => x * factor).ToList();
        Console.WriteLine(string.Join(",", res));
        int sum = nums.Aggregate(0, (acc, x) => acc + x * x);
        Console.WriteLine(sum);
        Func<int, int> adder = x => x + factor;
        factor = 100;
        Console.WriteLine(adder(5));
    }
}
"""),
    ("08_IteratorsAndAsync", r"""
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

public class Program
{
    static IEnumerable<int> EvensUpTo(int n)
    {
        for (int i = 0; i <= n; i++)
        {
            if (i % 2 == 0)
                yield return i;
            if (i >= 10)
                yield break;
        }
    }

    static async Task<int> ComputeAsync(int a, int b)
    {
        int x = await Task.FromResult(a * 2);
        int y = await Task.FromResult(b + 3);
        return x + y;
    }

    public static void Main()
    {
        var list = new List<int>();
        foreach (int v in EvensUpTo(20))
            list.Add(v);
        Console.WriteLine(string.Join(",", list));
        Console.WriteLine(ComputeAsync(10, 5).GetAwaiter().GetResult());
    }
}
"""),
    ("09_GenericsAndTuples", r"""
using System;

public class Box<T>
{
    public T Value;
    public Box(T value) { Value = value; }
    public Box<R> Map<R>(Func<T, R> fn) => new Box<R>(fn(Value));
}

public class Program
{
    static (int Min, int Max) MinMax(int[] a)
    {
        int mn = a[0], mx = a[0];
        for (int i = 1; i < a.Length; i++)
        {
            if (a[i] < mn) mn = a[i];
            if (a[i] > mx) mx = a[i];
        }
        return (mn, mx);
    }

    public static void Main()
    {
        var b = new Box<string>("hello").Map(s => s.ToUpperInvariant());
        Console.WriteLine(b.Value);
        var mm = MinMax(new[] { 7, 2, 9, 4, 1, 6 });
        Console.WriteLine($"{mm.Min},{mm.Max}");
    }
}
"""),
    ("10_Algorithms", r"""
using System;
using System.Text;

public class Program
{
    static uint Crc32(byte[] data)
    {
        uint crc = 0xFFFFFFFFu;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++)
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : (crc >> 1);
        }
        return ~crc;
    }

    static void QuickSort(int[] a, int lo, int hi)
    {
        if (lo >= hi) return;
        int pivot = a[(lo + hi) / 2];
        int i = lo, j = hi;
        while (i <= j)
        {
            while (a[i] < pivot) i++;
            while (a[j] > pivot) j--;
            if (i <= j)
            {
                int tmp = a[i];
                a[i] = a[j];
                a[j] = tmp;
                i++;
                j--;
            }
        }
        if (lo < j) QuickSort(a, lo, j);
        if (i < hi) QuickSort(a, i, hi);
    }

    public static void Main()
    {
        Console.WriteLine(Crc32(Encoding.ASCII.GetBytes("123456789")).ToString("x8"));
        int[] a = { 9, 3, 7, 1, 8, 2, 6, 4, 5, 0 };
        QuickSort(a, 0, a.Length - 1);
        Console.WriteLine(string.Join(",", a));
    }
}
"""),
]


def run(argv, cwd=None, timeout=60):
    try:
        return subprocess.run(
            argv, cwd=cwd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(argv, -9, "", "timeout")


def strip_kire_header(text):
    lines = text.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip() or "file format" in lines[i]):
        i += 1
    return "\n".join(lines[i:]) + "\n"


def split_jar_decompile(text):
    """Split `kire --decompile foo.jar` output into {entry_path: java_source}."""
    files = {}
    cur_path = None
    cur_lines = []
    for line in text.splitlines():
        m = re.match(r"^(\S+\.class):\s+file format jvm-class$", line)
        if m:
            if cur_path is not None:
                files[cur_path] = "\n".join(cur_lines).strip() + "\n"
            cur_path = m.group(1)
            cur_lines = []
            continue
        if cur_path is not None:
            cur_lines.append(line)
    if cur_path is not None:
        files[cur_path] = "\n".join(cur_lines).strip() + "\n"
    return files


def first_java_err(stderr):
    for line in stderr.splitlines():
        if "error:" in line:
            return re.sub(r"^.*?error:\s*", "", line).strip()[:120]
    for line in stderr.splitlines():
        if line.strip():
            return line.strip()[:120]
    return "unknown error"


def first_cs_err(stdout, stderr):
    combined = stdout + "\n" + stderr
    for line in combined.splitlines():
        m = re.search(r"error (CS\d+:[^[]+)", line)
        if m:
            return m.group(1).strip()[:120]
    for line in combined.splitlines():
        if "error" in line.lower():
            return line.strip()[:120]
    return "unknown error"


def test_java(work_root, verbose=False):
    configs = [
        ("java8-debug",  ["--release", "8", "-g"]),
        ("java8-strip",  ["--release", "8", "-g:none"]),
        ("java21-debug", ["--release", "21", "-g"]),
        ("java21-strip", ["--release", "21", "-g:none"]),
    ]
    print("\n================ JAVA (JVM) VERIFICATION ================")
    header = f"{'Case':<26}" + "".join(f"{name:<15}" for name, _ in configs)
    print(header)
    print("-" * len(header))

    totals = {name: collections.Counter() for name, _ in configs}
    err_groups = collections.Counter()
    err_examples = {}

    for case_name, supports_j8, src in JAVA_CASES:
        cls = re.search(r"public class (\w+)", src).group(1)
        row = f"{case_name:<26}"
        for cfg_name, flags in configs:
            if cfg_name.startswith("java8") and not supports_j8:
                row += f"{'n/a':<15}"
                continue
            totals[cfg_name]["total"] += 1
            d = tempfile.mkdtemp(prefix=f"java-{case_name}-{cfg_name}-", dir=work_root)
            orig_src = os.path.join(d, "orig")
            orig_cls = os.path.join(d, "orig_cls")
            dec_src = os.path.join(d, "dec")
            dec_cls = os.path.join(d, "dec_cls")
            os.makedirs(orig_src); os.makedirs(orig_cls)
            os.makedirs(dec_src); os.makedirs(dec_cls)

            java_file = os.path.join(orig_src, f"{cls}.java")
            with open(java_file, "w", encoding="utf-8") as f:
                f.write(src.lstrip())

            c1 = run(["javac", *flags, "-d", orig_cls, java_file])
            if c1.returncode != 0:
                row += f"{'orig-err':<15}"
                continue

            r1 = run(["java", "-cp", orig_cls, cls])
            if r1.returncode != 0:
                row += f"{'orig-run':<15}"
                continue

            # Pack all compiled .class files into a JAR so inner/nested classes
            # are resolved via `decompile_class_with_pool`.
            jar_path = os.path.join(d, f"{cls}.jar")
            class_files = []
            for root_dir, _, fnames in os.walk(orig_cls):
                for fn in fnames:
                    if fn.endswith(".class"):
                        full = os.path.join(root_dir, fn)
                        rel = os.path.relpath(full, orig_cls).replace("\\", "/")
                        class_files.append((full, rel))
            with zipfile.ZipFile(jar_path, "w") as zf:
                for full, rel in sorted(class_files):
                    zf.write(full, rel)

            k = run([KIRE, "--decompile", jar_path])
            if k.returncode != 0 or not k.stdout.strip():
                totals[cfg_name]["kire_err"] += 1
                row += f"{'kire-err':<15}"
                continue

            dec_files = split_jar_decompile(k.stdout)
            if not dec_files:
                totals[cfg_name]["kire_err"] += 1
                row += f"{'empty':<15}"
                continue

            written = []
            for entry, code in dec_files.items():
                jname = entry[:-6] + ".java"
                out_path = os.path.join(dec_src, jname)
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(code)
                written.append(out_path)

            c2 = run(["javac", "-d", dec_cls, *written])
            if c2.returncode != 0:
                totals[cfg_name]["no_compile"] += 1
                err = first_java_err(c2.stderr)
                err_groups[err] += 1
                err_examples.setdefault(err, (f"{case_name}/{cfg_name}", c2.stderr.strip()[:400], dec_files.get(f"{cls}.class", "")))
                row += f"{'no-compile':<15}"
                continue

            totals[cfg_name]["compiles"] += 1
            r2 = run(["java", "-cp", dec_cls, cls])
            if r2.returncode == 0 and r2.stdout == r1.stdout:
                totals[cfg_name]["same"] += 1
                row += f"{'OK':<15}"
            else:
                totals[cfg_name]["diff"] += 1
                err = f"run-diff: rc={r2.returncode} {first_java_err(r2.stderr) if r2.returncode else 'stdout differs'}"
                err_groups[err] += 1
                err_examples.setdefault(err, (f"{case_name}/{cfg_name}", f"ORIG:\n{r1.stdout}\nDEC:\n{r2.stdout}\nERR:\n{r2.stderr}", dec_files.get(f"{cls}.class", "")))
                row += f"{'DIFF':<15}"
        print(row)

    print("\nJava Summary:")
    for name, _ in configs:
        t = totals[name]
        print(f"  {name:<14}: compiles {t['compiles']:2d}/{t['total']:2d}, runs same {t['same']:2d}/{t['total']:2d} (no-compile={t['no_compile']}, diff={t['diff']})")

    if err_groups:
        print("\nTop Java Errors:")
        for err, cnt in err_groups.most_common(12):
            where, detail, _ = err_examples[err]
            print(f"  [{cnt:2d}x] {err}  (e.g. {where})")
            if verbose:
                for l in detail.splitlines()[:6]:
                    print(f"        {l}")
    return all(t["same"] == t["total"] for t in totals.values())


CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <NoWarn>CS0162;CS0168;CS0219;CS0414;CS0649;CS8321</NoWarn>
  </PropertyGroup>
</Project>
"""


def test_csharp(work_root, verbose=False):
    configs = [
        ("Debug",         ["-c", "Debug"]),
        ("Release-strip", ["-c", "Release", "-p:DebugType=none"]),
    ]
    print("\n================ C# (.NET 8) VERIFICATION ================")
    header = f"{'Case':<26}" + "".join(f"{name:<16}" for name, _ in configs)
    print(header)
    print("-" * len(header))

    totals = {name: collections.Counter() for name, _ in configs}
    err_groups = collections.Counter()
    err_examples = {}

    for case_name, src in CSHARP_CASES:
        row = f"{case_name:<26}"
        for cfg_name, flags in configs:
            totals[cfg_name]["total"] += 1
            d = tempfile.mkdtemp(prefix=f"cs-{case_name}-{cfg_name}-", dir=work_root)
            orig_dir = os.path.join(d, "orig")
            dec_dir = os.path.join(d, "dec")
            os.makedirs(orig_dir); os.makedirs(dec_dir)

            with open(os.path.join(orig_dir, "App.csproj"), "w", encoding="utf-8") as f:
                f.write(CSPROJ)
            with open(os.path.join(orig_dir, "Program.cs"), "w", encoding="utf-8") as f:
                f.write(src.lstrip())

            b1 = run(["dotnet", "build", "--nologo", "-v", "q", *flags, "-o", os.path.join(orig_dir, "out")], cwd=orig_dir, timeout=120)
            if b1.returncode != 0:
                row += f"{'orig-err':<16}"
                print(f"\n[orig build err {case_name}/{cfg_name}]: {b1.stdout}\n{b1.stderr}")
                continue

            dll_path = os.path.join(orig_dir, "out", "App.dll")
            r1 = run(["dotnet", dll_path], timeout=30)
            if r1.returncode != 0:
                row += f"{'orig-run':<16}"
                continue

            k = run([KIRE, "--decompile", "--compilable", dll_path])
            if k.returncode != 0 or not k.stdout.strip():
                totals[cfg_name]["kire_err"] += 1
                row += f"{'kire-err':<16}"
                continue

            dec_cs = strip_kire_header(k.stdout)
            with open(os.path.join(dec_dir, "App.csproj"), "w", encoding="utf-8") as f:
                f.write(CSPROJ)
            with open(os.path.join(dec_dir, "Program.cs"), "w", encoding="utf-8") as f:
                f.write(dec_cs)

            b2 = run(["dotnet", "build", "--nologo", "-v", "q", "-o", os.path.join(dec_dir, "out")], cwd=dec_dir, timeout=120)
            if b2.returncode != 0:
                totals[cfg_name]["no_compile"] += 1
                err = first_cs_err(b2.stdout, b2.stderr)
                err_groups[err] += 1
                err_examples.setdefault(err, (f"{case_name}/{cfg_name}", (b2.stdout + "\n" + b2.stderr).strip()[:500], dec_cs))
                row += f"{'no-compile':<16}"
                continue

            totals[cfg_name]["compiles"] += 1
            r2 = run(["dotnet", os.path.join(dec_dir, "out", "App.dll")], timeout=30)
            if r2.returncode == 0 and r2.stdout == r1.stdout:
                totals[cfg_name]["same"] += 1
                row += f"{'OK':<16}"
            else:
                totals[cfg_name]["diff"] += 1
                err = f"run-diff: rc={r2.returncode} {first_cs_err(r2.stdout, r2.stderr) if r2.returncode else 'stdout differs'}"
                err_groups[err] += 1
                err_examples.setdefault(err, (f"{case_name}/{cfg_name}", f"ORIG:\n{r1.stdout}\nDEC:\n{r2.stdout}\nERR:\n{r2.stderr}", dec_cs))
                row += f"{'DIFF':<16}"
        print(row)

    print("\nC# Summary:")
    for name, _ in configs:
        t = totals[name]
        print(f"  {name:<14}: compiles {t['compiles']:2d}/{t['total']:2d}, runs same {t['same']:2d}/{t['total']:2d} (no-compile={t['no_compile']}, diff={t['diff']})")

    if err_groups:
        print("\nTop C# Errors:")
        for err, cnt in err_groups.most_common(12):
            where, detail, _ = err_examples[err]
            print(f"  [{cnt:2d}x] {err}  (e.g. {where})")
            if verbose:
                for l in detail.splitlines()[:6]:
                    print(f"        {l}")
    return all(t["same"] == t["total"] for t in totals.values())


MINIMAL_JSON_DRIVER = r"""
import com.eclipsesource.json.*;
public class Driver {
    public static void main(String[] args) {
        String input = "{\"name\":\"Kire\",\"ver\":25,\"ok\":true,\"nil\":null,\"arr\":[1,-2.5,3e2,\"a\\nb\\u0041\"],\"nested\":{\"k\":\"v\"}}";
        JsonObject obj = Json.parse(input).asObject();
        System.out.println(obj.getString("name", "") + "|" + obj.getInt("ver", 0) + "|" + obj.getBoolean("ok", false));
        System.out.println(obj.get("nil").isNull() + "|" + obj.get("arr").asArray().size() + "|" + obj.get("arr").asArray().get(3).asString());
        System.out.println(obj.toString(WriterConfig.MINIMAL));
        System.out.println(obj.toString(WriterConfig.PRETTY_PRINT));
        try {
            Json.parse("{\"bad\": [1, 2}");
            System.out.println("NO_ERROR");
        } catch (ParseException pe) {
            System.out.println("ERR:" + pe.getLocation());
        }
    }
}
"""


TINYJSON_DRIVER = r"""
using System;
using System.Collections.Generic;
using TinyJson;

public class Person
{
    public string Name;
    public int Age;
    public bool Active;
    public List<int> Scores;
    public Dictionary<string, string> Meta;
}

public class Driver
{
    public static void Main()
    {
        var p = new Person
        {
            Name = "Kire",
            Age = 25,
            Active = true,
            Scores = new List<int> { 10, 20, 30 },
            Meta = new Dictionary<string, string> { ["lang"] = "C#", ["mode"] = "test" }
        };
        string json = p.ToJson();
        Console.WriteLine(json);
        var back = json.FromJson<Person>();
        Console.WriteLine($"{back.Name}|{back.Age}|{back.Active}|{string.Join(",", back.Scores)}|{back.Meta["lang"]}");
        var dict = "{\"a\":1,\"b\":[true,false,null,\"hi\\nthere\"],\"c\":-3.5}".FromJson<Dictionary<string, object>>();
        Console.WriteLine($"{dict["a"]}|{((List<object>)dict["b"]).Count}|{dict["c"]}");
    }
}
"""


def test_real_java(src_dir, work_root):
    java_files = []
    for r, _, fs in os.walk(src_dir):
        for f in fs:
            if f.endswith(".java"):
                java_files.append(os.path.join(r, f))
    ok_all = True
    for label, flags in [("debug", ["--release", "8", "-g"]), ("strip", ["--release", "8", "-g:none"])]:
        work = tempfile.mkdtemp(prefix=f"real-java-{label}-", dir=work_root)
        orig_cls = os.path.join(work, "orig_cls")
        dec_src = os.path.join(work, "dec_src")
        dec_cls = os.path.join(work, "dec_cls")
        os.makedirs(orig_cls); os.makedirs(dec_src); os.makedirs(dec_cls)

        c1 = run(["javac", *flags, "-d", orig_cls, *java_files], timeout=120)
        assert c1.returncode == 0, c1.stderr
        jar = os.path.join(work, "lib.jar")
        with zipfile.ZipFile(jar, "w") as zf:
            for r, _, fs in os.walk(orig_cls):
                for f in sorted(fs):
                    if f.endswith(".class"):
                        full = os.path.join(r, f)
                        zf.write(full, os.path.relpath(full, orig_cls).replace("\\", "/"))

        drv = os.path.join(work, "Driver.java")
        with open(drv, "w", encoding="utf-8") as f:
            f.write(MINIMAL_JSON_DRIVER)
        dc1 = run(["javac", "-cp", orig_cls, "-d", orig_cls, drv], timeout=120)
        assert dc1.returncode == 0, dc1.stderr
        r1 = run(["java", "-cp", orig_cls, "Driver"], timeout=30)
        assert r1.returncode == 0, r1.stderr

        k = run([KIRE, "--decompile", jar], timeout=120)
        assert k.returncode == 0, k.stderr
        dec_files = split_jar_decompile(k.stdout)
        written = []
        for entry, code in dec_files.items():
            p = os.path.join(dec_src, entry[:-6] + ".java")
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                f.write(code)
            written.append(p)

        c2 = run(["javac", "-d", dec_cls, *written], timeout=120)
        print(f"\n=== Real Java ({label}): {len(written)} top-level .java files ===")
        if c2.returncode == 0:
            print("  ALL FILES COMPILED CLEANLY!")
            dc2 = run(["javac", "-cp", dec_cls, "-d", dec_cls, drv], timeout=120)
            r2 = run(["java", "-cp", dec_cls, "Driver"], timeout=30) if dc2.returncode == 0 else dc2
            if r2.returncode == 0 and r2.stdout == r1.stdout:
                print("  DRIVER RUNS 100% IDENTICALLY!")
            else:
                ok_all = False
                print("  DRIVER DIFF:", r2.returncode, r2.stderr[:400])
        else:
            ok_all = False
            errs = [l for l in c2.stderr.splitlines() if ": error:" in l]
            print(f"  javac errors: {len(errs)} total")
    return ok_all


def test_real_cs(src_dir, work_root):
    ok_all = True
    for label, flags in [("Debug", ["-c", "Debug"]), ("Release-strip", ["-c", "Release", "-p:DebugType=none"])]:
        work = tempfile.mkdtemp(prefix=f"real-cs-{label}-", dir=work_root)
        orig = os.path.join(work, "orig")
        dec = os.path.join(work, "dec")
        os.makedirs(orig); os.makedirs(dec)
        with open(os.path.join(orig, "App.csproj"), "w", encoding="utf-8") as f:
            f.write(CSPROJ)
        for fn in ("JSONParser.cs", "JSONWriter.cs"):
            shutil.copyfile(os.path.join(src_dir, fn), os.path.join(orig, fn))
        with open(os.path.join(orig, "Driver.cs"), "w", encoding="utf-8") as f:
            f.write(TINYJSON_DRIVER)

        b1 = run(["dotnet", "build", "--nologo", "-v", "q", *flags, "-o", os.path.join(orig, "out")], cwd=orig, timeout=120)
        assert b1.returncode == 0, b1.stdout + "\n" + b1.stderr
        r1 = run(["dotnet", os.path.join(orig, "out", "App.dll")], timeout=30)
        assert r1.returncode == 0, r1.stderr

        k = run([KIRE, "--decompile", "--compilable", os.path.join(orig, "out", "App.dll")], timeout=120)
        assert k.returncode == 0, k.stderr
        dec_cs = strip_kire_header(k.stdout)

        with open(os.path.join(dec, "App.csproj"), "w", encoding="utf-8") as f:
            f.write(CSPROJ)
        with open(os.path.join(dec, "Program.cs"), "w", encoding="utf-8") as f:
            f.write(dec_cs)
        b2 = run(["dotnet", "build", "--nologo", "-v", "q", "-o", os.path.join(dec, "out")], cwd=dec, timeout=120)
        print(f"\n=== Real C# ({label}) ===")
        if b2.returncode == 0:
            print("  COMPILED CLEANLY!")
            r2 = run(["dotnet", os.path.join(dec, "out", "App.dll")], timeout=30)
            if r2.returncode == 0 and r2.stdout == r1.stdout:
                print("  RUNS 100% IDENTICALLY!")
            else:
                ok_all = False
                print("  RUNTIME DIFF:", r2.returncode, r2.stderr[:400])
        else:
            ok_all = False
            combined = b2.stdout + "\n" + b2.stderr
            errs = [m.group(1).strip() for m in re.finditer(r"error (CS\d+:[^[]+)", combined)]
            print(f"  dotnet build errors: {len(errs)} total")
    return ok_all


def main():
    global KIRE
    ap = argparse.ArgumentParser(description="Round-trip JVM and .NET decompiler verification")
    ap.add_argument("--only", choices=["java", "csharp", "both", "none"], default="both")
    ap.add_argument("--kire", default=None, help="Path to kire binary")
    ap.add_argument("--real-java", default=None, help="Optional path to minimal-json src/main/java")
    ap.add_argument("--real-cs", default=None, help="Optional path to TinyJson src directory")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--keep", default=None, help="Directory to keep generated files")
    args = ap.parse_args()

    if args.kire:
        KIRE = args.kire

    if args.keep:
        os.makedirs(args.keep, exist_ok=True)
        work = args.keep
    else:
        work = tempfile.mkdtemp(prefix="kire-jvm-cs-")

    ok = True
    try:
        if args.only in ("java", "both"):
            ok &= test_java(work, verbose=args.verbose)
        if args.only in ("csharp", "both"):
            ok &= test_csharp(work, verbose=args.verbose)
        if args.real_java:
            ok &= test_real_java(args.real_java, work)
        if args.real_cs:
            ok &= test_real_cs(args.real_cs, work)
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
