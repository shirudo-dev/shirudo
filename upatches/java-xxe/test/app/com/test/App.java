// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
package com.test;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.io.StringReader;
import java.util.Properties;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import org.xml.sax.InputSource;
import org.xml.sax.helpers.DefaultHandler;

/*
 * Stands for an application that parses XML, and answers the commands on
 * its stdin:
 *
 *	dom, sax, stax	what a new parser makes of the four documents
 *	held		the same for a DOM parser made as the JVM started
 *	set [V]		sets javax.xml.accessExternalDTD to V, or to ""
 *	copy		replaces the table of system properties by a copy of it
 *	wrap		replaces it by an empty one that has it as its defaults
 *	prop K		System.getProperty(K) in brackets, or null
 *
 * The argument is a directory run-tests.sh writes: text holds the word
 * SECRET, and dtd declares the entity e as SECRET.
 */
public final class App {
	private static final String PROPERTY = "javax.xml.accessExternalDTD";

	private interface Parser {
		String text(String xml) throws Exception;
	}

	private App() {
	}

	private static InputSource source(String xml) {
		return new InputSource(new StringReader(xml));
	}

	private static String dom(DocumentBuilder parser, String xml) throws Exception {
		return parser.parse(source(xml)).getDocumentElement().getTextContent();
	}

	private static String sax(String xml) throws Exception {
		final StringBuilder text = new StringBuilder();

		SAXParserFactory.newInstance().newSAXParser().parse(source(xml), new DefaultHandler() {
			@Override
			public void characters(char[] ch, int start, int length) {
				text.append(ch, start, length);
			}
		});
		return text.toString();
	}

	private static String stax(String xml) throws Exception {
		XMLStreamReader in = XMLInputFactory.newInstance().createXMLStreamReader(new StringReader(xml));
		StringBuilder text = new StringBuilder();

		while (in.hasNext())
			if (in.next() == XMLStreamConstants.CHARACTERS)
				text.append(in.getText());
		return text.toString();
	}

	/* "read" with SECRET in the text, "refused" when the JDK's error names the property. */
	private static String outcome(Parser parser, String doctype) {
		try {
			String text = parser.text("<!DOCTYPE r " + doctype + "><r>&e;</r>");

			return text.equals("SECRET") ? "read" : "text '" + text + "'";
		} catch (Exception e) {
			return String.valueOf(e.getMessage()).contains("accessExternalDTD") ? "refused" : e.toString();
		}
	}

	private static String outcomes(Parser parser, File dir) {
		String text = "SYSTEM \"" + new File(dir, "text").toURI() + "\"";
		String dtd = "SYSTEM \"" + new File(dir, "dtd").toURI() + "\"";

		return "general=" + outcome(parser, "[<!ENTITY e " + text + ">]")
			+ " parameter=" + outcome(parser, "[<!ENTITY % p " + dtd + "> %p;]")
			+ " subset=" + outcome(parser, dtd)
			+ " internal=" + outcome(parser, "[<!ENTITY e \"SECRET\">]");
	}

	public static void main(String[] args) throws Exception {
		File dir = new File(args[0]);
		DocumentBuilder held = DocumentBuilderFactory.newInstance().newDocumentBuilder();
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
		String line;

		System.out.println("ready");
		while ((line = in.readLine()) != null) {
			String[] command = line.split(" ");
			String answer = "done";

			switch (command[0]) {
			case "dom":
				answer = outcomes(xml -> dom(DocumentBuilderFactory.newInstance().newDocumentBuilder(), xml), dir);
				break;
			case "held":
				answer = outcomes(xml -> dom(held, xml), dir);
				break;
			case "sax":
				answer = outcomes(App::sax, dir);
				break;
			case "stax":
				answer = outcomes(App::stax, dir);
				break;
			case "set":
				System.setProperty(PROPERTY, command.length > 1 ? command[1] : "");
				break;
			case "copy":
				Properties copy = new Properties();
				copy.putAll(System.getProperties());
				System.setProperties(copy);
				break;
			case "wrap":
				System.setProperties(new Properties(System.getProperties()));
				break;
			case "prop":
				answer = System.getProperty(command[1]);
				if (answer != null)
					answer = "[" + answer + "]";
				break;
			default:
				answer = "unknown command";
			}
			System.out.println("= " + answer);
		}
	}
}
