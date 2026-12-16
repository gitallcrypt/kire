package demo;

import java.util.List;
import java.util.function.Function;

public class Modern {
    public record Point(int x, int y) {
        public int manhattan() {
            return Math.abs(x) + Math.abs(y);
        }
    }

    public static String joinUpper(List<String> words) {
        StringBuilder sb = new StringBuilder();
        for (String w : words) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(w.toUpperCase());
        }
        return sb.toString();
    }

    public static int applyLambda(int v, int factor) {
        Function<Integer, Integer> fn = x -> x * factor + 1;
        return fn.apply(v);
    }

    public static int parseWithMultiCatch(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return -1;
        } catch (NullPointerException e) {
            return -2;
        }
    }
}
