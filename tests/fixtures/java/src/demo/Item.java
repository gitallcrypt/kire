package demo;

public class Item {
    public static final int MAX_QTY = 1000;
    private final String name;
    private int priceCents;
    private int qty;

    public Item(String name, int priceCents, int qty) {
        this.name = name;
        this.priceCents = priceCents;
        this.qty = qty;
    }

    public String getName() {
        return this.name;
    }

    public int totalCents() {
        return this.priceCents * this.qty;
    }

    public String describe() {
        return this.name + " x" + this.qty + " = " + totalCents();
    }
}
