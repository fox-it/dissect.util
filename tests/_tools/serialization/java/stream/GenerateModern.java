package testdata;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Writes the Java serialization streams of features that Java 8 doesn't have, for tests/serialization/test_java.py.
 *
 * <p>Usage: java testdata.GenerateModern OUTPUT_DIRECTORY
 */
public class GenerateModern {

    interface Contents {
        void write(ObjectOutputStream out) throws IOException;
    }

    static void write(File dir, String name, Contents contents) throws IOException {
        try (var out = new ObjectOutputStream(new FileOutputStream(new File(dir, name + ".ser")))) {
            contents.write(out);
        }
        System.out.println("Wrote " + name + ".ser");
    }

    public static void main(String[] args) throws IOException {
        var dir = new File(args[0]);
        dir.mkdirs();
        write(dir, "immutable", GenerateModern::immutable);
        write(dir, "records", GenerateModern::records);
    }

    /** The immutable collections of List.of, Set.of and Map.of are written as java.util.CollSer. */
    static void immutable(ObjectOutputStream out) throws IOException {
        out.writeObject(List.of());
        out.writeObject(List.of(1, 2, 3));
        out.writeObject(Set.of("only"));
        // The iteration order of these is randomized for every JVM
        out.writeObject(Set.of("s1", "s2", "s3"));
        out.writeObject(Map.of());
        out.writeObject(Map.of("k", "v"));
        out.writeObject(Map.ofEntries(Map.entry("a", 1), Map.entry("b", 2), Map.entry("c", 3)));
        // A list that allows null elements
        out.writeObject(Stream.of("x", null).toList());
        out.writeObject(Collections.unmodifiableSequencedCollection(new ArrayList<>(List.of("sc"))));
        out.writeObject(Collections.unmodifiableSequencedSet(new LinkedHashSet<>(List.of("ss"))));
        out.writeObject(Collections.unmodifiableSequencedMap(new LinkedHashMap<>(Map.of("sm", 1))));
    }

    record Point(int x, int y) implements Serializable {
    }

    record Line(Point start, Point end, List<String> tags) implements Serializable {
    }

    static void records(ObjectOutputStream out) throws IOException {
        out.writeObject(new Point(1, 2));
        out.writeObject(new Line(new Point(0, 0), new Point(3, 4), List.of("a", "b")));
    }
}
