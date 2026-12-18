package com.example;

import com.example.vulnerable.Gadget;

/** Simulates a long-running service calling the "vulnerable" method on a timer. */
public class TargetApp {
    public static void main(String[] args) throws Exception {
        System.out.println("[TargetApp] started, pid=" + ProcessHandle.current().pid());
        int i = 0;
        while (true) {
            // Mirrors a real caller: a shield in block mode throws instead of
            // running the gadget call, and this loop's own error handling
            // decides what happens next (log and move on), same as any
            // caller wrapping a risky deserialization/lookup call today.
            try {
                String result = Gadget.lookup("req-" + i);
                System.out.println("[TargetApp] lookup ok: " + result);
            } catch (SecurityException blocked) {
                System.out.println("[TargetApp] lookup BLOCKED by shield: " + blocked.getMessage());
            }

            // com.example.vulnerable.LazyGadget is referenced only inside
            // this branch, so the JVM provably has not loaded it before
            // iteration 5 — exercises ShieldClassFileTransformer's
            // first-load instrumentation path, which Gadget above (loaded
            // at iteration 0) can never test.
            if (i >= 5) {
                try {
                    String result = com.example.vulnerable.LazyGadget.summon("req-" + i);
                    System.out.println("[TargetApp] summon ok: " + result);
                } catch (SecurityException blocked) {
                    System.out.println("[TargetApp] summon BLOCKED by shield: " + blocked.getMessage());
                }
            }

            i++;
            Thread.sleep(2000);
        }
    }
}
