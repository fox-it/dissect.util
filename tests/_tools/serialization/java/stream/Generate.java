package testdata;

import java.io.Externalizable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.NotSerializableException;
import java.io.ObjectInput;
import java.io.ObjectOutput;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;
import java.io.ObjectStreamConstants;
import java.io.ObjectStreamField;
import java.io.OutputStream;
import java.io.Serializable;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.net.URI;
import java.net.URL;
import java.sql.Time;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.MonthDay;
import java.time.OffsetDateTime;
import java.time.OffsetTime;
import java.time.Period;
import java.time.Year;
import java.time.YearMonth;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Stack;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.Vector;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import javax.crypto.spec.SecretKeySpec;

/**
 * Writes the Java serialization streams used by tests/serialization/java/stream/.
 *
 * <p>This file runs on both Java 8 and Java 25, so it must stay compatible with Java 8. Features of newer Java versions
 * belong in GenerateModern.java. All values are fixed, so the streams are the same on every run (for a given JDK).
 *
 * <p>Usage: java testdata.Generate OUTPUT_DIRECTORY
 */
public class Generate implements Serializable {
    private static final long serialVersionUID = 1L;

    int outerField = 8;

    interface Contents {
        void write(ObjectOutputStream out) throws Exception;
    }

    static void write(File dir, String name, Contents contents) throws Exception {
        try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(new File(dir, name + ".ser")))) {
            contents.write(out);
        }
        System.out.println("Wrote " + name + ".ser");
    }

    public static void main(String[] args) throws Exception {
        File dir = new File(args[0]);
        dir.mkdirs();

        // Protocol
        write(dir, "primitives", Generate::primitives);
        write(dir, "strings", Generate::strings);
        write(dir, "arrays", Generate::arrays);
        write(dir, "objects", Generate::objects);
        write(dir, "custom", Generate::custom);
        write(dir, "enums", Generate::enums);
        write(dir, "classes", Generate::classes);
        write(dir, "proxy", Generate::proxy);
        write(dir, "reset", Generate::reset);
        write(dir, "exception", Generate::exception);
        write(dir, "protocol1", Generate::protocol1);
        write(dir, "deep", Generate::deep);
        write(dir, "lambda", Generate::lambda);
        write(dir, "throwable", Generate::throwable);
        appended(dir);
        annotated(dir);

        // JDK classes
        write(dir, "boxed", Generate::boxed);
        write(dir, "collections", Generate::collections);
        write(dir, "maps", Generate::maps);
        write(dir, "time", Generate::time);
        write(dir, "values", Generate::values);
        write(dir, "secretkeys", Generate::secretkeys);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Protocol
    // ---------------------------------------------------------------------------------------------------------------

    /** Primitive data at the top level of the stream (block data), around an object. */
    static void primitives(ObjectOutputStream out) throws IOException {
        out.writeBoolean(true);
        out.writeByte(-2);
        out.writeShort(-3);
        out.writeChar('€');
        out.writeInt(-4);
        out.writeLong(-5L);
        out.writeFloat(1.5f);
        out.writeDouble(-2.25);
        out.writeUTF("héllo 世界 😀 \u0000");
        out.writeObject("between");
        // More than the 1024 bytes of a block, so Java splits this over several TC_BLOCKDATALONG records
        byte[] large = new byte[3000];
        for (int i = 0; i < large.length; i++) {
            large[i] = (byte) i;
        }
        out.write(large);
        out.writeInt(0x01020304);
    }

    static void strings(ObjectOutputStream out) throws IOException {
        out.writeObject("");
        out.writeObject("hello");
        out.writeObject("héllo wörld");
        out.writeObject("日本国");
        out.writeObject("😀");
        out.writeObject("nul\u0000byte");
        out.writeObject("lone \ud800 surrogate");
        // A modified UTF-8 length of more than 65535 bytes is written as TC_LONGSTRING
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < 70000; i++) {
            builder.append((char) ('a' + i % 26));
        }
        builder.append('é');
        out.writeObject(builder.toString());
        String shared = "shared";
        out.writeObject(shared);
        out.writeObject(shared);
        out.writeObject(new String(shared));
    }

    static void arrays(ObjectOutputStream out) throws IOException {
        out.writeObject(new byte[] {0, 1, -1, 127, -128});
        out.writeObject(new char[] {'a', 'é', '\ud83d', '\ude00', '\ud800'});
        out.writeObject(new short[] {-1, 0, Short.MAX_VALUE});
        out.writeObject(new int[] {Integer.MIN_VALUE, 0, Integer.MAX_VALUE});
        out.writeObject(new long[] {Long.MIN_VALUE, 0, Long.MAX_VALUE});
        out.writeObject(new float[] {1.5f, -0.0f, Float.POSITIVE_INFINITY});
        out.writeObject(new double[] {0.1, Double.NEGATIVE_INFINITY, Double.MIN_VALUE});
        out.writeObject(new boolean[] {true, false, true});
        out.writeObject(new String[] {"a", null, "b"});
        out.writeObject(new Object[] {1, "two", null, new int[] {3}});
        out.writeObject(new int[][] {{1, 2}, {}, null});
        out.writeObject(new int[0]);
        Object[] self = new Object[2];
        self[0] = "self";
        self[1] = self;
        out.writeObject(self);
        int[] shared = {7, 8, 9};
        out.writeObject(new Object[] {shared, shared});
    }

    static class AllTypes implements Serializable {
        private static final long serialVersionUID = 1L;
        static int ignoredStatic = 1;
        transient int ignoredTransient = 2;
        boolean z = true;
        byte b = -1;
        char c = '€';
        short s = -2;
        int i = -3;
        long j = -4L;
        float f = 0.5f;
        double d = -0.25;
        String str = "string";
        Object nothing = null;
        Integer boxed = 1234;
        int[] array = {1, 2};
    }

    static class Base implements Serializable {
        private static final long serialVersionUID = 2L;
        int x = 1;
        String name = "base";
    }

    static class Derived extends Base {
        private static final long serialVersionUID = 3L;
        int x = 2;
        int y = 3;
    }

    static class NotSerializableBase {
        int hidden = 4;
    }

    static class SerializableChild extends NotSerializableBase implements Serializable {
        private static final long serialVersionUID = 4L;
        int visible = 5;
    }

    static class Node implements Serializable {
        private static final long serialVersionUID = 5L;
        String name;
        Node next;

        Node(String name) {
            this.name = name;
        }
    }

    class Inner implements Serializable {
        private static final long serialVersionUID = 6L;
        int value = 7;

        int outerValue() {
            // Use the outer instance, so javac keeps the this$0 field on every Java version
            return outerField;
        }
    }

    static void objects(ObjectOutputStream out) throws IOException {
        out.writeObject(new AllTypes());
        out.writeObject(new Derived());
        out.writeObject(new SerializableChild());
        Node self = new Node("self");
        self.next = self;
        out.writeObject(self);
        Node first = new Node("first");
        Node second = new Node("second");
        first.next = second;
        second.next = first;
        out.writeObject(first);
        out.writeObject(new Generate().new Inner());
    }

    static class WithWriteObject implements Serializable {
        private static final long serialVersionUID = 10L;
        int field = 1;

        private void writeObject(ObjectOutputStream out) throws IOException {
            out.defaultWriteObject();
            out.writeInt(42);
            out.writeObject("custom");
            out.writeUTF("utf");
            out.writeObject(new int[] {1, 2});
        }
    }

    static class WithEmptyWriteObject implements Serializable {
        private static final long serialVersionUID = 11L;
        String field = "value";

        private void writeObject(ObjectOutputStream out) throws IOException {
            out.defaultWriteObject();
        }
    }

    static class WithPutFields implements Serializable {
        private static final long serialVersionUID = 12L;
        private static final ObjectStreamField[] serialPersistentFields = {
            new ObjectStreamField("virtual", String.class), new ObjectStreamField("count", int.class),
        };
        transient String actual = "actual";

        private void writeObject(ObjectOutputStream out) throws IOException {
            ObjectOutputStream.PutField fields = out.putFields();
            fields.put("virtual", "virtual " + actual);
            fields.put("count", 3);
            out.writeFields();
        }
    }

    static class WithLargeCustomData implements Serializable {
        private static final long serialVersionUID = 13L;

        private void writeObject(ObjectOutputStream out) throws IOException {
            out.defaultWriteObject();
            byte[] data = new byte[5000];
            for (int i = 0; i < data.length; i++) {
                data[i] = (byte) (i * 7);
            }
            out.writeInt(data.length);
            out.write(data);
            out.writeObject("after");
        }
    }

    public static class ExternalizableThing implements Externalizable {
        private static final long serialVersionUID = 14L;

        public ExternalizableThing() {
        }

        @Override
        public void writeExternal(ObjectOutput out) throws IOException {
            out.writeInt(5);
            out.writeUTF("external");
            out.writeObject("object");
            out.writeLong(6L);
        }

        @Override
        public void readExternal(ObjectInput in) {
        }
    }

    static class CustomBase implements Serializable {
        private static final long serialVersionUID = 15L;
        int base = 1;

        private void writeObject(ObjectOutputStream out) throws IOException {
            out.defaultWriteObject();
            out.writeInt(100);
        }
    }

    static class CustomDerived extends CustomBase {
        private static final long serialVersionUID = 16L;
        int derived = 2;

        private void writeObject(ObjectOutputStream out) throws IOException {
            out.defaultWriteObject();
            out.writeInt(200);
        }
    }

    static void custom(ObjectOutputStream out) throws IOException {
        out.writeObject(new WithWriteObject());
        out.writeObject(new WithEmptyWriteObject());
        out.writeObject(new WithPutFields());
        out.writeObject(new WithLargeCustomData());
        out.writeObject(new ExternalizableThing());
        out.writeObject(new CustomDerived());
    }

    enum Color {
        RED, GREEN, BLUE
    }

    enum Operation {
        PLUS {
            @Override
            int apply(int a, int b) {
                return a + b;
            }
        },
        MINUS {
            @Override
            int apply(int a, int b) {
                return a - b;
            }
        };

        abstract int apply(int a, int b);
    }

    static class EnumHolder implements Serializable {
        private static final long serialVersionUID = 20L;
        Color color = Color.GREEN;
        Color[] colors = {Color.RED, Color.BLUE, Color.RED};
        Operation operation = Operation.MINUS;
    }

    static void enums(ObjectOutputStream out) throws IOException {
        out.writeObject(Color.RED);
        out.writeObject(Color.RED);
        out.writeObject(Operation.PLUS);
        out.writeObject(new EnumHolder());
        out.writeObject(Color.class);
    }

    static void classes(ObjectOutputStream out) throws IOException {
        // A bare class descriptor, which is a TC_CLASSDESC at the top level of the stream
        out.writeObject(ObjectStreamClass.lookup(Base.class));
        out.writeObject(String.class);
        out.writeObject(int.class);
        out.writeObject(int[].class);
        out.writeObject(String[].class);
        out.writeObject(Base.class);
        out.writeObject(Runnable.class);
    }

    static class Handler implements InvocationHandler, Serializable {
        private static final long serialVersionUID = 30L;
        String name = "handler";

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) {
            return null;
        }
    }

    static Object newProxy() {
        return Proxy.newProxyInstance(
            Generate.class.getClassLoader(), new Class<?>[] {Runnable.class, Comparable.class}, new Handler());
    }

    static void proxy(ObjectOutputStream out) throws IOException {
        out.writeObject(newProxy());
    }

    static void reset(ObjectOutputStream out) throws IOException {
        Node node = new Node("reset");
        out.writeObject(node);
        out.writeObject(node);
        out.reset();
        out.writeObject(node);
        out.writeUnshared(node);
        out.writeObject(node);
    }

    static class NotSerializableThing {
    }

    static class Holder implements Serializable {
        private static final long serialVersionUID = 40L;
        String before = "before";
        Object thing = new NotSerializableThing();
    }

    static void exception(ObjectOutputStream out) throws IOException {
        // Fails halfway through the object, after its "before" field, so the stream contains a TC_EXCEPTION
        try {
            out.writeObject(new Holder());
        } catch (NotSerializableException e) {
            // Expected
        }
        // The writer resets its handles after the exception, so the reference in this array is only resolved
        // correctly when the reader resets its handles as well
        String text = "after";
        out.writeObject(new Object[] {text, text});
        // Fails before anything of the object is written
        try {
            out.writeObject(new NotSerializableThing());
        } catch (NotSerializableException e) {
            // Expected
        }
        out.writeObject("end");
    }

    static void protocol1(ObjectOutputStream out) throws IOException {
        out.useProtocolVersion(ObjectStreamConstants.PROTOCOL_VERSION_1);
        out.writeObject(new Base());
        out.writeObject(new ExternalizableThing());
    }

    static void deep(ObjectOutputStream out) throws IOException {
        Node head = null;
        for (int i = 0; i < 2000; i++) {
            Node node = new Node("node" + i);
            node.next = head;
            head = node;
        }
        out.writeObject(head);
        List<Object> list = new ArrayList<Object>();
        list.add("innermost");
        for (int i = 0; i < 500; i++) {
            List<Object> outer = new ArrayList<Object>();
            outer.add(list);
            list = outer;
        }
        out.writeObject(list);
    }

    static void lambda(ObjectOutputStream out) throws IOException {
        Function<String, String> function = (Function<String, String> & Serializable) value -> value + "!";
        out.writeObject(function);
    }

    static void throwable(ObjectOutputStream out) throws IOException {
        IllegalStateException cause = new IllegalStateException("cause");
        cause.setStackTrace(new StackTraceElement[] {new StackTraceElement("testdata.Example", "inner", "Example.java", 10)});
        RuntimeException error = new RuntimeException("outer", cause);
        error.setStackTrace(new StackTraceElement[] {
            new StackTraceElement("testdata.Example", "outer", "Example.java", 20),
            new StackTraceElement("testdata.Example", "main", null, -2),
        });
        out.writeObject(error);
    }

    /** Two streams in one file, as written by an application that appends to a file with a new ObjectOutputStream. */
    static void appended(File dir) throws Exception {
        write(dir, "appended", new Contents() {
            @Override
            public void write(ObjectOutputStream out) throws IOException {
                out.writeObject("first");
                out.writeObject(new Object[] {"first", "x"});
            }
        });
        try (ObjectOutputStream out = new ObjectOutputStream(new FileOutputStream(new File(dir, "appended.ser"), true))) {
            out.writeObject("second");
            // References handle 0x7E0000 again, which is "second" in this stream
            out.writeObject(new Object[] {"second", "y"});
        }
        System.out.println("Appended to appended.ser");
    }

    /** Writes class annotations, like RMI does with the codebase of a class. */
    static class AnnotatingOutputStream extends ObjectOutputStream {
        AnnotatingOutputStream(OutputStream out) throws IOException {
            super(out);
        }

        @Override
        protected void annotateClass(Class<?> cl) throws IOException {
            writeObject("codebase " + cl.getSimpleName());
            writeInt(cl.getSimpleName().length());
        }

        @Override
        protected void annotateProxyClass(Class<?> cl) throws IOException {
            writeUTF("proxy");
        }
    }

    static void annotated(File dir) throws Exception {
        try (ObjectOutputStream out = new AnnotatingOutputStream(new FileOutputStream(new File(dir, "annotated.ser")))) {
            out.writeObject(new Base());
            out.writeObject(newProxy());
        }
        System.out.println("Wrote annotated.ser");
    }

    // ---------------------------------------------------------------------------------------------------------------
    // JDK classes
    // ---------------------------------------------------------------------------------------------------------------

    static void boxed(ObjectOutputStream out) throws IOException {
        out.writeObject(Boolean.TRUE);
        out.writeObject(Boolean.FALSE);
        out.writeObject(Byte.valueOf((byte) -1));
        out.writeObject(Short.valueOf((short) -2));
        out.writeObject(Character.valueOf('€'));
        out.writeObject(Integer.valueOf(Integer.MIN_VALUE));
        out.writeObject(Long.valueOf(Long.MAX_VALUE));
        out.writeObject(Float.valueOf(1.5f));
        out.writeObject(Float.valueOf(Float.NaN));
        out.writeObject(Double.valueOf(-0.0));
        out.writeObject(Double.valueOf(Double.POSITIVE_INFINITY));
        out.writeObject(BigInteger.ZERO);
        out.writeObject(new BigInteger("123456789012345678901234567890"));
        out.writeObject(new BigInteger("-98765432109876543210"));
        out.writeObject(BigInteger.ONE.shiftLeft(200));
        out.writeObject(BigDecimal.ZERO);
        out.writeObject(new BigDecimal("1.50"));
        out.writeObject(new BigDecimal("-123.456"));
        out.writeObject(new BigDecimal("1E+10"));
        out.writeObject(new BigDecimal("3.14159265358979323846264338327950288419716939937510"));
        out.writeObject(new AtomicBoolean(true));
        out.writeObject(new AtomicInteger(-7));
        out.writeObject(new AtomicLong(1L << 40));
    }

    static <T> List<T> listOf(T... values) {
        return new ArrayList<T>(Arrays.asList(values));
    }

    static void collections(ObjectOutputStream out) throws IOException {
        out.writeObject(new ArrayList<Object>());
        List<Object> list = listOf("a", 1, null);
        list.add(listOf("nested"));
        out.writeObject(list);
        out.writeObject(new LinkedList<String>(Arrays.asList("x", "y")));
        Vector<String> vector = new Vector<String>(10);
        vector.add("v1");
        vector.add("v2");
        out.writeObject(vector);
        Stack<String> stack = new Stack<String>();
        stack.push("bottom");
        stack.push("top");
        out.writeObject(stack);
        ArrayDeque<String> deque = new ArrayDeque<String>();
        deque.addLast("d2");
        deque.addFirst("d1");
        deque.addLast("d3");
        out.writeObject(deque);
        out.writeObject(new HashSet<String>(Arrays.asList("s1", "s2", "s3")));
        out.writeObject(new LinkedHashSet<String>(Arrays.asList("l3", "l1", "l2")));
        out.writeObject(new TreeSet<String>(Arrays.asList("t2", "t3", "t1")));
        TreeSet<String> insensitive = new TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
        insensitive.addAll(Arrays.asList("b", "A", "c"));
        out.writeObject(insensitive);
        out.writeObject(Arrays.asList("as", "list"));
        out.writeObject(Collections.unmodifiableList(listOf("u1")));
        out.writeObject(Collections.unmodifiableList(new LinkedList<String>(Arrays.asList("u2"))));
        out.writeObject(Collections.unmodifiableSet(new LinkedHashSet<String>(Arrays.asList("u3"))));
        out.writeObject(Collections.unmodifiableCollection(listOf("u4")));
        out.writeObject(Collections.unmodifiableSortedSet(new TreeSet<String>(Arrays.asList("u5"))));
        out.writeObject(Collections.unmodifiableNavigableSet(new TreeSet<String>(Arrays.asList("u6"))));
        out.writeObject(Collections.synchronizedList(listOf("y1")));
        out.writeObject(Collections.synchronizedList(new LinkedList<String>(Arrays.asList("y2"))));
        out.writeObject(Collections.synchronizedSet(new LinkedHashSet<String>(Arrays.asList("y3"))));
        out.writeObject(Collections.synchronizedCollection(listOf("y4")));
        out.writeObject(Collections.synchronizedSortedSet(new TreeSet<String>(Arrays.asList("y5"))));
        out.writeObject(Collections.synchronizedNavigableSet(new TreeSet<String>(Arrays.asList("y6"))));
        out.writeObject(Collections.emptyList());
        out.writeObject(Collections.emptySet());
        out.writeObject(Collections.emptyNavigableSet());
        out.writeObject(Collections.singletonList("one"));
        out.writeObject(Collections.singleton("only"));
        List<Object> self = listOf("self");
        self.add(self);
        out.writeObject(self);
    }

    static void maps(ObjectOutputStream out) throws IOException {
        Map<String, Object> hashMap = new HashMap<String, Object>();
        hashMap.put("k1", "v1");
        hashMap.put("k2", 2);
        hashMap.put(null, "null key");
        hashMap.put("null value", null);
        out.writeObject(hashMap);
        Map<String, Integer> linked = new LinkedHashMap<String, Integer>();
        linked.put("z", 1);
        linked.put("a", 2);
        linked.put("m", 3);
        out.writeObject(linked);
        Map<String, Integer> accessOrder = new LinkedHashMap<String, Integer>(16, 0.75f, true);
        accessOrder.put("first", 1);
        accessOrder.put("second", 2);
        accessOrder.get("first");
        out.writeObject(accessOrder);
        Map<String, Integer> treeMap = new TreeMap<String, Integer>();
        treeMap.put("b", 2);
        treeMap.put("c", 3);
        treeMap.put("a", 1);
        out.writeObject(treeMap);
        Map<String, Integer> reversed = new TreeMap<String, Integer>(Collections.<String>reverseOrder());
        reversed.putAll(treeMap);
        out.writeObject(reversed);
        Hashtable<String, String> hashtable = new Hashtable<String, String>();
        hashtable.put("h1", "x");
        hashtable.put("h2", "y");
        out.writeObject(hashtable);
        Properties properties = new Properties();
        properties.setProperty("p1", "one");
        properties.setProperty("p2", "two");
        out.writeObject(properties);
        Properties withDefaults = new Properties(properties);
        withDefaults.setProperty("p3", "three");
        out.writeObject(withDefaults);
        Map<String, Integer> concurrent = new ConcurrentHashMap<String, Integer>();
        concurrent.put("c1", 1);
        concurrent.put("c2", 2);
        out.writeObject(concurrent);
        out.writeObject(Collections.unmodifiableMap(new HashMap<String, Integer>(Collections.singletonMap("um", 1))));
        out.writeObject(Collections.unmodifiableSortedMap(new TreeMap<String, Integer>(Collections.singletonMap("us", 2))));
        out.writeObject(Collections.unmodifiableNavigableMap(new TreeMap<String, Integer>(Collections.singletonMap("un", 3))));
        out.writeObject(Collections.synchronizedMap(new HashMap<String, Integer>(Collections.singletonMap("ym", 4))));
        out.writeObject(Collections.synchronizedSortedMap(new TreeMap<String, Integer>(Collections.singletonMap("ys", 5))));
        out.writeObject(Collections.synchronizedNavigableMap(new TreeMap<String, Integer>(Collections.singletonMap("yn", 6))));
        out.writeObject(Collections.emptyMap());
        out.writeObject(Collections.emptySortedMap());
        out.writeObject(Collections.singletonMap("key", "value"));
        // Keys that are different in Java but equal in Python
        Map<Object, String> colliding = new HashMap<Object, String>();
        colliding.put(Boolean.TRUE, "boolean");
        colliding.put(1, "integer");
        out.writeObject(colliding);
        // A key that Python can't hash once it is converted to a list
        Map<Object, String> unhashable = new HashMap<Object, String>();
        unhashable.put(listOf("key"), "list key");
        out.writeObject(unhashable);
        Map<String, Object> nested = new HashMap<String, Object>();
        nested.put("inner", new HashMap<String, Integer>(Collections.singletonMap("deep", 1)));
        out.writeObject(nested);
        Map<String, Object> self = new HashMap<String, Object>();
        self.put("self", self);
        out.writeObject(self);
    }

    static void time(ObjectOutputStream out) throws IOException {
        out.writeObject(new Date(1700000000123L));
        out.writeObject(new Date(-1000L));
        Timestamp timestamp = new Timestamp(1700000000123L);
        timestamp.setNanos(123456789);
        out.writeObject(timestamp);
        out.writeObject(new java.sql.Date(1700000000000L));
        out.writeObject(new Time(45296000L));
        out.writeObject(Instant.ofEpochSecond(1700000000L, 123456789));
        out.writeObject(Instant.ofEpochSecond(-1L, 500000000));
        out.writeObject(LocalDate.of(2024, 2, 29));
        out.writeObject(LocalTime.of(14, 0));
        out.writeObject(LocalTime.of(14, 30));
        out.writeObject(LocalTime.of(14, 30, 15));
        out.writeObject(LocalTime.of(14, 30, 15, 123456789));
        out.writeObject(LocalDateTime.of(2024, 2, 29, 23, 59, 58, 1000));
        out.writeObject(OffsetDateTime.of(2024, 1, 2, 3, 4, 5, 0, ZoneOffset.ofHours(-5)));
        out.writeObject(ZonedDateTime.of(2024, 7, 1, 12, 0, 0, 0, ZoneId.of("Europe/Amsterdam")));
        out.writeObject(ZonedDateTime.of(2024, 7, 1, 12, 0, 0, 0, ZoneOffset.ofHoursMinutes(5, 30)));
        out.writeObject(ZoneId.of("Europe/Amsterdam"));
        out.writeObject(ZoneOffset.UTC);
        out.writeObject(ZoneOffset.ofHoursMinutes(-3, -30));
        out.writeObject(ZoneOffset.ofTotalSeconds(3723));
        out.writeObject(OffsetTime.of(8, 15, 0, 0, ZoneOffset.ofHours(1)));
        out.writeObject(Duration.ofMinutes(90));
        out.writeObject(Duration.ofMillis(-1500));
        out.writeObject(Duration.ofSeconds(1, 1));
        out.writeObject(Period.of(1, 2, 3));
        out.writeObject(Period.ZERO);
        out.writeObject(Year.of(2024));
        out.writeObject(YearMonth.of(2024, 3));
        out.writeObject(MonthDay.of(12, 25));
        // Outside of the range of Python's datetime
        out.writeObject(Instant.MAX);
    }

    @SuppressWarnings("deprecation")
    static void values(ObjectOutputStream out) throws IOException {
        out.writeObject(UUID.fromString("123e4567-e89b-12d3-a456-426614174000"));
        out.writeObject(new UUID(-1L, -2L));
        out.writeObject(URI.create("https://user@example.com:8443/path/file?query=1#fragment"));
        out.writeObject(new URL("https://user@example.com:8443/path/file?query=1#fragment"));
        out.writeObject(new URL("file:/tmp/test.txt"));
        out.writeObject(new File("/tmp/some file.txt"));
        out.writeObject(Locale.US);
        out.writeObject(Locale.GERMAN);
        out.writeObject(new Locale("ja", "JP", "JP"));
        out.writeObject(Locale.forLanguageTag("zh-Hant-TW"));
        out.writeObject(Locale.ROOT);
    }

    /** The keys that a JCEKS keystore contains, encrypted in a javax.crypto.SealedObject. */
    static void secretkeys(ObjectOutputStream out) throws IOException {
        byte[] key = new byte[32];
        for (int i = 0; i < key.length; i++) {
            key[i] = (byte) i;
        }
        out.writeObject(new SecretKeySpec(key, "AES"));
        out.writeObject(new SecretKeySpec(key, "HmacSHA256"));
    }
}
