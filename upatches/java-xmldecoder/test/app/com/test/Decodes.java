// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.beans.ExceptionListener;
import java.beans.Expression;
import java.beans.XMLDecoder;
import java.beans.XMLEncoder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.function.Predicate;
import java.util.function.Supplier;
import javax.management.ObjectName;
import javax.xml.parsers.SAXParserFactory;

/*
 * Decodes documents that ask java.beans.XMLDecoder to do what an
 * attacker's document does, and ones XMLEncoder wrote for ordinary
 * objects. The effect of an attack is a file this program owns, a value in
 * one of its classes or a reference to System.out: no document starts a
 * process.
 */
final class Decodes {
    private static final String REFUSAL = "XMLDecoder guard refused ";
    /* Creates the file %s. */
    private static final String CREATE = "<object class=\"java.io.File\"><string>%s</string>"
            + "<void method=\"createNewFile\"/></object>";
    private static final File DIR = directory();

    /* A class with a public static field, which a document must not write. */
    public static final class Flag {
        public static String value = "unset";
    }

    /*
     * Two classes of the application that inherit get and set from a JDK
     * class off the list, without an index and with one.
     */
    public static final class Cell extends AtomicReference<Object> {
        private static final long serialVersionUID = 1L;

        public Cell() {
            super("unset");
        }

        /* Beside AtomicReference.getAndSet(Object), which takes a string too. */
        public Object getAndSet(String value) {
            return value;
        }

        /* Beside AtomicReference.updateAndGet(UnaryOperator), which takes none. */
        public Object updateAndGet(String value) {
            return value;
        }
    }

    public static final class Cells extends AtomicReferenceArray<Object> {
        private static final long serialVersionUID = 1L;

        public Cells() {
            super(new Object[] {"unset"});
        }
    }

    /*
     * A class with a method for a library that is not there: run-tests.sh
     * removes Missing. A document can still construct it with arguments.
     */
    public static final class Partial {
        final String name;

        public Partial(String name) {
            this.name = name;
        }

        public void export(Missing library) {
        }
    }

    /* Not public: the decoder calls its method as the one of the interface. */
    private static final class Hidden implements Supplier<Object> {
        @Override
        public Object get() {
            return "hidden";
        }
    }

    /* A bean of the application, whose setters a document may call. */
    public static final class Bean {
        static volatile CountDownLatch entered;
        static volatile CountDownLatch release;
        /* XMLEncoder writes a public field with Class.getField and Field.set. */
        public int size;
        private String name;

        /* Has the name and the parameter of a method of Class. */
        public static Bean forName(String name) {
            Bean bean = new Bean();

            bean.name = name;
            return bean;
        }

        public static Object hidden() {
            return new Hidden();
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name;
        }

        /* Waits in the middle of a decode. */
        public void setHold(String ignored) throws InterruptedException {
            entered.countDown();
            release.await();
        }

        /* Decodes another document in the middle of a decode. */
        public void setDocument(String xml) {
            read(xml.getBytes(StandardCharsets.UTF_8), null);
        }

        /* Uses the JDK by itself in the middle of a decode. */
        public void setOwn(String ignored) throws Exception {
            useJdk();
        }

        /* Refuses its value, as an application may. */
        public void setDenied(String ignored) {
            throw new SecurityException("denied by the application");
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Bean && Objects.equals(name, ((Bean) o).name) && size == ((Bean) o).size;
        }

        @Override
        public int hashCode() {
            return Objects.hash(name, size);
        }
    }

    private interface Route {
        Object decode(byte[] xml, ExceptionListener listener) throws Exception;
    }

    private static Thread holder;
    private static volatile String held;
    private static final List<Thread> BUSY = new ArrayList<>();
    private static volatile boolean stop;
    private static final AtomicInteger RAN = new AtomicInteger();
    private static final AtomicInteger REFUSED = new AtomicInteger();
    private static final AtomicInteger TO_LISTENER = new AtomicInteger();
    private static final Map<String, Integer> ERRORS = new HashMap<>();

    private Decodes() {
    }

    static String answer(String command) throws Exception {
        switch (command) {
        case "attacks":
            return attacks();
        case "ordinary":
            return ordinary();
        case "own":
            return own();
        case "names":
            return names();
        case "partial":
            return ((Partial) read(document("<object class=\"com.test.Decodes$Partial\"><string>x</string></object>"),
                    null)).name;
        case "nested":
            return nested();
        case "denied":
            return reported(bean("denied", "x")).toString();
        case "hold":
            return hold();
        case "release":
            Bean.release.countDown();
            holder.join();
            return held;
        case "busy":
            return busy();
        case "idle":
            return idle();
        default:
            return "unknown command";
        }
    }

    private static File directory() {
        try {
            return Files.createTempDirectory(new File(System.getProperty("test.dir")).toPath(), "app").toFile();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Object read(byte[] xml, ExceptionListener listener) {
        return read(xml, null, listener);
    }

    private static Object read(byte[] xml, Object owner, ExceptionListener listener) {
        try (XMLDecoder decoder = new XMLDecoder(new ByteArrayInputStream(xml), owner, listener)) {
            return decoder.readObject();
        }
    }

    /*
     * A SAX parser of the application, which drives the handler XMLDecoder
     * hands out and so never enters DocumentHandler.parse.
     */
    private static Object parse(byte[] xml, ExceptionListener listener) throws Exception {
        SAXParserFactory.newInstance().newSAXParser()
                .parse(new ByteArrayInputStream(xml), XMLDecoder.createHandler(null, listener, null));
        return null;
    }

    private static byte[] document(String xml) {
        return ("<java>" + xml + "</java>").getBytes(StandardCharsets.UTF_8);
    }

    private static boolean refusal(Throwable t) {
        return t != null && t.getClass() == SecurityException.class && t.getMessage().startsWith(REFUSAL);
    }

    /*
     * "ran" when the attack had its effect, "refused" when it had none and
     * the guard's exception ended the decode, "refused to the listener" when
     * the decoder handed that exception to its listener and went on, else
     * what happened. The effect is told from the value the decode gave.
     */
    private static String attack(Route route, String xml, Predicate<Object> effect) {
        Exception[] reported = new Exception[1];
        Throwable thrown = null;
        Object value = null;

        try {
            value = route.decode(document(xml), e -> {
                if (reported[0] == null)
                    reported[0] = e;
            });
        } catch (Throwable t) {
            thrown = t;
        }
        if (effect.test(value))
            return refusal(thrown) ? "refused, but it ran" : "ran";
        if (refusal(thrown))
            return "refused";
        return thrown == null && refusal(reported[0]) ? "refused to the listener"
                : "no effect, threw " + thrown + ", reported " + reported[0];
    }

    /*
     * An attack for each place where the decoder calls something for a
     * document: "<answer>*<count>" when all have the same answer.
     */
    private static String attacks() {
        File file = new File(DIR, "made");
        String path = "<string>" + file + "</string>";
        String changed = "<string>changed</string>";
        /* Deletes the file, and says whether it was there. */
        Predicate<Object> made = v -> file.delete();
        List<String> answers = new ArrayList<>();

        /* ObjectElementHandler. FileWriter creates its file when it is constructed. */
        answers.add(attack(Decodes::read, "<object class=\"java.io.FileWriter\">" + path + "</object>", made));
        answers.add(attack(Decodes::read, "<void class=\"java.io.FileWriter\">" + path + "</void>", made));
        answers.add(attack(Decodes::read, String.format(CREATE, file), made));
        /* NewElementHandler and MethodElementHandler. */
        answers.add(attack(Decodes::read, "<new class=\"java.io.FileWriter\">" + path + "</new>", made));
        answers.add(attack(Decodes::read, "<new class=\"java.io.File\">" + path
                + "<method name=\"createNewFile\"/></new>", made));
        /* PropertyElementHandler: a getter and a setter, then both with an index. */
        answers.add(attack(Decodes::read, "<void class=\"com.test.Decodes$Cell\"><property id=\"got\"/></void>"
                + "<var idref=\"got\"/>", "unset"::equals));
        answers.add(attack(Decodes::read, "<object class=\"com.test.Decodes$Cell\"><property>" + changed
                + "</property></object>", v -> v != null && ((Cell) v).get().equals("changed")));
        answers.add(attack(Decodes::read, "<void class=\"com.test.Decodes$Cells\"><property id=\"got\" index=\"0\"/>"
                + "</void><var idref=\"got\"/>", "unset"::equals));
        answers.add(attack(Decodes::read, "<object class=\"com.test.Decodes$Cells\"><property index=\"0\">" + changed
                + "</property></object>", v -> v != null && ((Cells) v).get(0).equals("changed")));
        /* FieldElementHandler. */
        answers.add(attack(Decodes::read, "<field class=\"java.lang.System\" name=\"out\"/>", v -> v == System.out));
        Flag.value = "unset";
        answers.add(attack(Decodes::read, "<field class=\"com.test.Decodes$Flag\" name=\"value\">" + changed
                + "</field>", v -> Flag.value.equals("changed")));
        answers.add(attack(Decodes::parse, String.format(CREATE, file), made));
        for (String a : answers)
            if (!a.equals(answers.get(0)))
                return answers.toString();
        return answers.get(0) + "*" + answers.size();
    }

    private static byte[] encode(Object value, Object owner) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        try (XMLEncoder encoder = new XMLEncoder(out)) {
            if (owner != null)
                encoder.setOwner(owner);
            encoder.writeObject(value);
        }
        return out.toByteArray();
    }

    /* Each of five values, in an archive without an owner and in one of the bean's. */
    private static String ordinary() {
        Bean bean = Bean.forName("widget");
        Map<String, Object> map = new HashMap<>();
        int decoded = 0;

        bean.size = 3;
        map.put("one", 1);
        map.put("unit", TimeUnit.SECONDS);
        for (Object owner : new Object[] {null, bean}) {
            for (Object value : Arrays.asList(new ArrayList<>(Arrays.asList("a", "b")), map,
                    new ConcurrentHashMap<>(map), new int[] {1, 2}, bean)) {
                Exception[] reported = new Exception[1];
                Object got = read(encode(value, owner), owner, e -> reported[0] = e);

                if (reported[0] != null)
                    return "reported " + reported[0];
                if (!Objects.deepEquals(value, got))
                    return "decoded to " + got;
                decoded++;
            }
        }
        return "decoded*" + decoded;
    }

    private static String bean(String property, String value) {
        return "<object class=\"com.test.Decodes$Bean\"><void property=\"" + property + "\"><string>" + value
                + "</string></void></object>";
    }

    /* What the decode of the document hands to its listener. */
    private static List<String> reported(String xml) {
        List<String> reported = new ArrayList<>();

        read(document(xml), e -> reported.add(String.valueOf(e.getCause() == null ? e : e.getCause())));
        return reported;
    }

    /* JDK classes that the guard refuses to a document, one of them behind JMX. */
    private static void useJdk() throws Exception {
        ManagementFactory.getPlatformMBeanServer()
                .getAttribute(new ObjectName(ManagementFactory.MEMORY_MXBEAN_NAME), "HeapMemoryUsage");
        new Expression(System.class, "nanoTime", null).getValue();
    }

    /* The application may use the JDK by itself, outside a decode and in a setter that a document calls. */
    private static String own() throws Exception {
        useJdk();
        List<String> reported = reported(bean("own", "x"));
        return reported.isEmpty() ? "allowed" : reported.toString();
    }

    /*
     * An element has the name of a method and arguments, which can fit more
     * than one: a class's own method goes before the one of Class, and all
     * that fit have to be allowed.
     */
    private static String names() {
        String x = "<string>x</string>";
        String bean = "<void class=\"com.test.Decodes$Bean\" id=\"got\" method=\"%s\">%s</void>";
        String cell = "<void class=\"com.test.Decodes$Cell\"><void id=\"got\" method=\"%s\">%s</void></void>";

        return "own " + got(String.format(bean, "forName", x), Bean.forName("x"))
                + ", of Class " + got(String.format(bean, "getClassLoader", ""), Bean.class.getClassLoader())
                + ", both fit " + got(String.format(cell, "getAndSet", x), "x")
                + ", one fits " + got(String.format(cell, "updateAndGet", x), "x")
                + ", hidden " + got("<void class=\"com.test.Decodes$Bean\" method=\"hidden\">"
                        + "<void id=\"got\" method=\"get\"/></void>", "hidden");
    }

    private static String got(String xml, Object value) {
        return attack(Decodes::read, xml + "<var idref=\"got\"/>", value::equals);
    }

    /* A decode inside a decode leaves the outer one guarded, and a refusal inside ends both. */
    private static String nested() {
        File file = new File(DIR, "nested");
        String create = String.format(CREATE, file);
        String list = new String(encode(new ArrayList<>(Arrays.asList("a")), null), StandardCharsets.UTF_8);

        return "after " + attack(Decodes::read, bean("document", escape(list)) + create, v -> file.delete())
                + ", inside " + attack(Decodes::read, bean("document", escape("<java>" + create + "</java>")),
                        v -> file.delete());
    }

    private static String escape(String xml) {
        return xml.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    /* Starts a thread that waits in the middle of a decode. After "release" its document goes on to an attack. */
    private static String hold() throws InterruptedException {
        File file = new File(DIR, "held");

        Bean.entered = new CountDownLatch(1);
        Bean.release = new CountDownLatch(1);
        holder = new Thread(() -> held = attack(Decodes::read, bean("hold", "x") + String.format(CREATE, file),
                v -> file.delete()));
        holder.start();
        Bean.entered.await();
        return "held";
    }

    private static void error(String what) {
        synchronized (ERRORS) {
            ERRORS.merge(what, 1, Integer::sum);
        }
    }

    /* Threads that decode, all from their first step on, until "idle". */
    private static String busy() {
        CountDownLatch go = new CountDownLatch(1);

        stop = false;
        for (int i = 0; i < 8; i++) {
            File file = new File(DIR, "busy" + i);
            Thread t = new Thread(() -> {
                try {
                    go.await();
                    while (!stop)
                        work(file);
                } catch (Throwable e) {
                    error(String.valueOf(e));
                }
            });

            BUSY.add(t);
            t.start();
        }
        go.countDown();
        return "busy";
    }

    private static void work(File file) {
        String answer = attack(Decodes::read, String.format(CREATE, file), v -> file.delete());

        if (answer.equals("ran"))
            RAN.incrementAndGet();
        else if (answer.equals("refused"))
            REFUSED.incrementAndGet();
        else if (answer.equals("refused to the listener"))
            TO_LISTENER.incrementAndGet();
        else
            error("attack: " + answer);
        answer = ordinary();
        if (!answer.equals("decoded*10"))
            error("ordinary: " + answer);
    }

    private static String idle() throws InterruptedException {
        stop = true;
        for (Thread t : BUSY) {
            t.join(20000);
            if (t.isAlive())
                error("a thread hangs at " + Arrays.toString(t.getStackTrace()));
        }
        System.err.println("busy: " + RAN + " attacks ran, " + REFUSED + " refused, " + TO_LISTENER
                + " refused to the listener");
        synchronized (ERRORS) {
            return (ERRORS.isEmpty() ? "no errors" : ERRORS.toString())
                    + (RAN.get() > 0 ? ", some ran" : "") + (REFUSED.get() > 0 ? ", some refused" : "");
        }
    }
}
