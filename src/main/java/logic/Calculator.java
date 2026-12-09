package logic;

/**
 * Provides integer arithmetic operations independently of the user interface and Burp Suite
 * integration.
 *
 * <p>Serves as a proof-of-concept for separating application logic from presentation and
 * integration layers.
 */
public class Calculator {

    /**
     * Adds two signed 32-bit integers.
     *
     * <p>Arithmetic overflow is explicitly prevented rather than allowing Java's default integer
     * wraparound behaviour.
     *
     * @param a the first integer operand
     * @param b the second integer operand
     * @return the sum of the two operands
     * @throws ArithmeticException if the result exceeds the representable range of a Java int
     */
    public int add(int a, int b) {
        // CHECKED ARITHMETIC: Prevent silent integer overflow.
        return Math.addExact(a, b);
    }
}
