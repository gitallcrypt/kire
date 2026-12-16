package demo;

public class Inventory {
    public static int classify(int code) {
        switch (code) {
            case 1:
                return 10;
            case 2:
                return 20;
            case 3:
                return 30;
            default:
                return -1;
        }
    }

    public static int totalValue(Item[] items) {
        int sum = 0;
        for (int i = 0; i < items.length; i++) {
            Item it = items[i];
            if (it != null) {
                sum += it.totalCents();
            }
        }
        return sum;
    }

    public static int safeParse(String s, int fallback) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    public static void main(String[] args) {
        Item[] items = new Item[2];
        items[0] = new Item("Apple", 150, 4);
        items[1] = new Item("Bread", 320, 2);
        int total = totalValue(items);
        System.out.println(items[0].describe());
        System.out.println("Total=" + total + " cls=" + classify(2) + " parsed=" + safeParse("42", 0));
    }
}
