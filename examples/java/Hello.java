public class Hello {
    static int helper(int n) {
        int sum = 0;
        for (int i = 0; i < n; i++) {
            sum += i;
        }
        return sum;
    }

    public static void main(String[] args) {
        int result = helper(10);
        System.out.println("Hello");
        System.out.println(result);
    }
}
