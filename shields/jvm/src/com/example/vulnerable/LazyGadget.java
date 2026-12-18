package com.example.vulnerable;

/**
 * Same stand-in role as Gadget, but deliberately never referenced by
 * TargetApp until well after startup, so the JVM provably has not
 * loaded this class yet when a shield targets it — the scenario
 * Gadget alone can't exercise, since it's loaded at TargetApp's very
 * first iteration.
 */
public class LazyGadget {
    public static String summon(String name) {
        System.out.println("[LazyGadget] summon() executing for: " + name);
        return "summoned:" + name;
    }
}
