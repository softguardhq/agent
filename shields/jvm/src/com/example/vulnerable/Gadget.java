package com.example.vulnerable;

/** Stand-in for a vulnerable method a real shield would target (e.g. a JNDI lookup gadget chain). */
public class Gadget {
    public static String lookup(String name) {
        System.out.println("[Gadget] lookup() executing for: " + name);
        return "resolved:" + name;
    }
}
