// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// Says which of the Java shields java-base64, java-pqc-tls and
// java-sql-inj the JVM runs, one line each:
//   base64 guard|jdk|decoded   who refused the input BadDecoder decodes
//   tls <provider> <provider>  of SSLContext.getInstance("TLS"), and of
//                              one pinned to SunJSSE
//   sql blocked|ran            whether a statement with OR 1=1 ran
//   agent <digest>|none        the index of shields java-agent applied
//
//   java -jar javaShields.jar                  the lines, once
//   java -jar javaShields.jar resident <port>  a JVM that keeps running,
//       and writes them to each connection to 127.0.0.1:<port>
//
// The statement is the JVM's own, so that no database is needed: the
// shield instruments every class that implements java.sql.Statement.

import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLWarning;
import java.sql.Statement;
import java.util.Base64;
import javax.net.ssl.SSLContext;

public class JavaShields {
    private static final String CANDIDATE = "A".repeat(64) + "A=";
    private static final String GUARD = "Rejected Base64 x64 tail-underflow candidate";
    private static final String INJECTION = "SELECT * FROM users WHERE name = 'a' OR 1=1";

    private static String base64() {
        try {
            Base64.getDecoder().decode(CANDIDATE);
            return "decoded";
        } catch (IllegalArgumentException e) {
            return GUARD.equals(e.getMessage()) ? "guard" : "jdk";
        }
    }

    private static String tls() throws Exception {
        return SSLContext.getInstance("TLS").getProvider().getName() + " "
               + SSLContext.getInstance("TLS", "SunJSSE").getProvider().getName();
    }

    private static String sql() throws Exception {
        try (Statement s = new Fake()) {
            s.executeQuery(INJECTION);
            return "ran";
        } catch (SecurityException e) {
            return "blocked";
        }
    }

    private static void all(PrintStream out) throws Exception {
        out.println("base64 " + base64());
        out.println("tls " + tls());
        out.println("sql " + sql());
        out.println("agent " + System.getProperty("shirudo.agent", "none"));
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            all(System.out);
            return;
        }
        if (args.length != 2 || !args[0].equals("resident"))
            throw new IllegalArgumentException("usage: javaShields [resident <port>]");
        try (ServerSocket control = new ServerSocket(Integer.parseInt(args[1]), 1,
                                                     InetAddress.getByName("127.0.0.1"))) {
            for (;;) {
                try (Socket c = control.accept();
                     PrintStream out = new PrintStream(c.getOutputStream(), true, "UTF-8")) {
                    all(out);
                }
            }
        }
    }

    // A statement that runs nothing: executeQuery returns null.
    private static final class Fake implements Statement {
        public ResultSet executeQuery(String sql) { return null; }
        public int executeUpdate(String sql) { return 0; }
        public void close() {}
        public int getMaxFieldSize() { return 0; }
        public void setMaxFieldSize(int max) {}
        public int getMaxRows() { return 0; }
        public void setMaxRows(int max) {}
        public void setEscapeProcessing(boolean enable) {}
        public int getQueryTimeout() { return 0; }
        public void setQueryTimeout(int seconds) {}
        public void cancel() {}
        public SQLWarning getWarnings() { return null; }
        public void clearWarnings() {}
        public void setCursorName(String name) {}
        public boolean execute(String sql) { return false; }
        public ResultSet getResultSet() { return null; }
        public int getUpdateCount() { return -1; }
        public boolean getMoreResults() { return false; }
        public void setFetchDirection(int direction) {}
        public int getFetchDirection() { return ResultSet.FETCH_FORWARD; }
        public void setFetchSize(int rows) {}
        public int getFetchSize() { return 0; }
        public int getResultSetConcurrency() { return ResultSet.CONCUR_READ_ONLY; }
        public int getResultSetType() { return ResultSet.TYPE_FORWARD_ONLY; }
        public void addBatch(String sql) {}
        public void clearBatch() {}
        public int[] executeBatch() { return new int[0]; }
        public Connection getConnection() { return null; }
        public boolean getMoreResults(int current) { return false; }
        public ResultSet getGeneratedKeys() { return null; }
        public int executeUpdate(String sql, int keys) { return 0; }
        public int executeUpdate(String sql, int[] columns) { return 0; }
        public int executeUpdate(String sql, String[] columns) { return 0; }
        public boolean execute(String sql, int keys) { return false; }
        public boolean execute(String sql, int[] columns) { return false; }
        public boolean execute(String sql, String[] columns) { return false; }
        public int getResultSetHoldability() { return ResultSet.CLOSE_CURSORS_AT_COMMIT; }
        public boolean isClosed() { return false; }
        public void setPoolable(boolean poolable) {}
        public boolean isPoolable() { return false; }
        public void closeOnCompletion() {}
        public boolean isCloseOnCompletion() { return false; }
        public <T> T unwrap(Class<T> type) { return null; }
        public boolean isWrapperFor(Class<?> type) { return false; }
    }
}
