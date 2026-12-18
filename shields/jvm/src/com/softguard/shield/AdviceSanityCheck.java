package com.softguard.shield;

import net.bytebuddy.ByteBuddy;
import net.bytebuddy.agent.ByteBuddyAgent;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.dynamic.loading.ClassReloadingStrategy;
import net.bytebuddy.matcher.ElementMatchers;

import java.lang.instrument.Instrumentation;

/** Standalone sanity check: does Advice injection work at all, independent of AgentBuilder? */
public class AdviceSanityCheck {
    public static void main(String[] args) throws Exception {
        Instrumentation inst = ByteBuddyAgent.install();
        System.out.println("calling before instrumentation:");
        com.example.vulnerable.Gadget.lookup("pre");

        new ByteBuddy()
            .redefine(com.example.vulnerable.Gadget.class)
            .visit(Advice.to(ShieldAgent.LogOnlyAdvice.class).on(ElementMatchers.named("lookup")))
            .make()
            .load(com.example.vulnerable.Gadget.class.getClassLoader(), ClassReloadingStrategy.fromInstalledAgent());

        System.out.println("calling after instrumentation:");
        com.example.vulnerable.Gadget.lookup("post");
    }
}
