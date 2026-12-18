package com.softguard.shield;

import net.bytebuddy.ByteBuddy;
import net.bytebuddy.asm.Advice;
import net.bytebuddy.description.type.TypeDescription;
import net.bytebuddy.dynamic.ClassFileLocator;
import net.bytebuddy.dynamic.DynamicType;
import net.bytebuddy.dynamic.loading.ClassReloadingStrategy;
import net.bytebuddy.matcher.ElementMatchers;
import net.bytebuddy.pool.TypePool;
import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.file.Files;
import java.security.ProtectionDomain;
import java.time.Instant;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Proof-of-concept JVM shield shim (Phases A/B of
 * shields/README.md). Watches the
 * shields.json file softguard-agent's shield-sync mode writes, and for
 * every jvm_method_block target, instruments the matching class+method
 * — live, with no restart, whether the class is already loaded
 * (redefined on the spot) or loads later (caught on its first real
 * definition via ShieldClassFileTransformer) — to either log the
 * firing (log_only) or throw instead of letting the real method body
 * run (block), per the shield's own enforce_mode.
 */
public class ShieldAgent {
    private static volatile String lastContent = "";
    // Already-loaded classes are instrumented via direct redefine below
    // (proven more reliable in this environment than AgentBuilder's
    // RedefinitionStrategy.RETRANSFORMATION, which silently produced a
    // no-op transform here for reasons not fully root-caused — see
    // shields/README.md's note on this). A
    // class not yet loaded when its shield appears is instrumented on
    // its *first* real class-definition event instead, via
    // ShieldClassFileTransformer below — a genuine
    // java.lang.instrument.ClassFileTransformer, not AgentBuilder, so
    // the AgentBuilder no-op finding doesn't apply to it; it only fires
    // on first define (classBeingRedefined == null), so it never
    // overlaps with the redefine-based path below, which only ever
    // touches already-loaded classes. Clean removal (a shield
    // disabled/rejected upstream reverting the class to its original,
    // un-instrumented bytecode) is also built, in applyIfChanged() below
    // — it doesn't need the transformer, just a plain (no-.visit())
    // redefine, since ByteBuddy already rebuilds from the original
    // classfile each time rather than the currently-mutated bytecode.
    //
    // Keyed by "ruleKey|enforceMode", not just ruleKey: a human flipping
    // the same already-approved shield from log_only to block (or back)
    // must trigger a fresh redefinition with the other Advice class, not
    // be skipped as "already applied". Re-redefining is safe because
    // ByteBuddy's redefine() reads the class's *original* bytecode from
    // the classpath via the classloader each time, not the currently
    // mutated in-JVM version — so re-running it with a different Advice
    // class replaces the instrumentation rather than stacking onto it.
    // Confirmed by hitting exactly this scenario in manual verification.
    private static final Set<String> INSTRUMENTED = new HashSet<>();

    // Keyed by "className#methodName" so LogOnlyAdvice.enter() — a single
    // shared static method, not one per shield — can report which shield
    // actually fired. Populated in applyIfChanged() as shields are
    // instrumented; read on every single call to the instrumented method,
    // so this needs to be a real concurrent map, not a synchronized one
    // a hot method would contend on.
    static final Map<String, ActiveShield> ACTIVE_BY_KEY = new ConcurrentHashMap<>();
    private static final Pattern ORIGIN_PATTERN = Pattern.compile("([\\w.$]+)\\.(\\w+)\\(");

    static final class ActiveShield {
        final String id;
        final String ruleKey;
        final String enforceMode;
        ActiveShield(String id, String ruleKey, String enforceMode) {
            this.id = id;
            this.ruleKey = ruleKey;
            this.enforceMode = enforceMode;
        }
    }

    /** A shield waiting for its target class's first real load — consumed and removed by {@link ShieldClassFileTransformer}. */
    static final class PendingShield {
        final String id;
        final String ruleKey;
        final String methodName;
        final String enforceMode;
        PendingShield(String id, String ruleKey, String methodName, String enforceMode) {
            this.id = id;
            this.ruleKey = ruleKey;
            this.methodName = methodName;
            this.enforceMode = enforceMode;
        }
    }

    // Keyed by className (dot form). A CopyOnWriteArrayList per class
    // because the JVM's class-loading thread (any application thread,
    // not just the poll thread) reads this concurrently via
    // ShieldClassFileTransformer while applyIfChanged() writes it.
    static final Map<String, List<PendingShield>> PENDING_BY_CLASSNAME = new ConcurrentHashMap<>();

    public static void premain(String agentArgs, Instrumentation inst) {
        String envPath = System.getenv("SOFTGUARD_SHIELDS_FILE");
        final String path = envPath == null ? "shields.json" : envPath;
        File shieldsFile = new File(path);
        File parent = shieldsFile.getAbsoluteFile().getParentFile();
        final String firedPath = new File(parent, "shield-fired.jsonl").getPath();
        System.out.println("[ShieldAgent] starting, watching " + path + " (reporting fires to " + firedPath + ")");
        FIRED_EVENTS_PATH = firedPath;
        // canRetransform=false: this transformer only needs first-define
        // events (classBeingRedefined == null below), never
        // retransformClasses() calls — those don't apply here, and the
        // already-loaded-class path uses Instrumentation.redefineClasses()
        // directly (via ClassReloadingStrategy.of(inst)), which doesn't
        // invoke registered transformers at all, so the two paths never
        // overlap or interfere with each other.
        inst.addTransformer(new ShieldClassFileTransformer(), false);
        Thread t = new Thread(() -> pollLoop(path, inst));
        t.setDaemon(true);
        t.setName("softguard-shield-sync");
        t.start();
    }

    // Set once in premain(); read by LogOnlyAdvice.enter() on every
    // instrumented call, so a plain static field (not a method param) —
    // Advice-injected bytecode can only easily read static state or
    // @Advice.-annotated parameters, not arbitrary constructor-injected
    // config.
    static volatile String FIRED_EVENTS_PATH = "shield-fired.jsonl";

    private static void pollLoop(String path, Instrumentation inst) {
        while (true) {
            try {
                applyIfChanged(path, inst);
            } catch (Exception e) {
                System.out.println("[ShieldAgent] poll error (keeping last-applied shields): " + e);
            }
            try {
                Thread.sleep(2000);
            } catch (InterruptedException ignored) {
            }
        }
    }

    private static void applyIfChanged(String path, Instrumentation inst) throws IOException {
        File f = new File(path);
        if (!f.exists()) return;
        String content = new String(Files.readAllBytes(f.toPath()));
        if (content.equals(lastContent)) return;
        lastContent = content;

        JSONArray shields = new JSONArray(content);
        System.out.println("[ShieldAgent] shields.json changed — " + shields.length() + " shield(s) present");

        // Every className#methodName any current shield targets — used
        // below to revert anything this shim previously applied whose
        // shield has since disappeared entirely (disabled/rejected
        // upstream), not just changed mode.
        Set<String> targetedThisTick = new HashSet<>();

        for (int i = 0; i < shields.length(); i++) {
            JSONObject shield = shields.getJSONObject(i);
            JSONObject target = shield.getJSONObject("target");
            if (!"jvm_method_block".equals(target.optString("kind"))) continue;

            String className = target.getString("className");
            String methodName = target.getString("methodName");
            targetedThisTick.add(className + "#" + methodName);
            String ruleKey = shield.getString("rule_key");
            String cve = shield.optString("source_cve", "?");
            String enforceMode = shield.optString("enforce_mode", "log_only");
            String id = shield.getString("id");

            String appliedKey = ruleKey + "|" + enforceMode;
            if (INSTRUMENTED.contains(appliedKey)) continue; // already applied, in this exact mode, this tick-over-tick

            Class<?> loaded = findLoadedClass(inst, className);
            if (loaded == null) {
                registerPending(className, methodName, ruleKey, enforceMode, id);
                System.out.println("[ShieldAgent]   " + className + " not loaded yet — registered to instrument automatically on its first class load");
                continue;
            }

            boolean modeChange = INSTRUMENTED.removeIf(k -> k.startsWith(ruleKey + "|"));
            System.out.println("[ShieldAgent]   " + (modeChange ? "~ (mode change) " : "+ ") + className + "." + methodName + "() <- " + ruleKey + " (" + cve + ", mode=" + enforceMode + ")");

            ACTIVE_BY_KEY.put(className + "#" + methodName, new ActiveShield(id, ruleKey, enforceMode));

            Class<?> adviceClass = "block".equals(enforceMode) ? BlockingAdvice.class : LogOnlyAdvice.class;
            new ByteBuddy()
                .redefine(loaded)
                .visit(Advice.to(adviceClass).on(ElementMatchers.named(methodName)))
                .make()
                .load(loaded.getClassLoader(), ClassReloadingStrategy.of(inst));

            INSTRUMENTED.add(appliedKey);
            System.out.println("[ShieldAgent] applied to already-loaded class — no restart needed");
        }

        revertShieldsNoLongerPresent(targetedThisTick, inst);
        prunePending(targetedThisTick);
    }

    /** Replaces any existing pending entry for the same ruleKey — e.g. a human flipping enforce_mode before the target class ever loads. */
    private static void registerPending(String className, String methodName, String ruleKey, String enforceMode, String id) {
        PENDING_BY_CLASSNAME.compute(className, (k, existing) -> {
            List<PendingShield> list = existing == null ? new CopyOnWriteArrayList<>() : existing;
            list.removeIf(p -> p.ruleKey.equals(ruleKey));
            list.add(new PendingShield(id, ruleKey, methodName, enforceMode));
            return list;
        });
    }

    /** Mirrors {@link #revertShieldsNoLongerPresent} for shields whose target class never loaded in the first place: drop the pending entry so a disabled shield doesn't instrument a class that loads later. */
    private static void prunePending(Set<String> targetedThisTick) {
        Iterator<Map.Entry<String, List<PendingShield>>> it = PENDING_BY_CLASSNAME.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, List<PendingShield>> entry = it.next();
            String className = entry.getKey();
            entry.getValue().removeIf(p -> !targetedThisTick.contains(className + "#" + p.methodName));
            if (entry.getValue().isEmpty()) it.remove();
        }
    }

    /**
     * Reverts any class#method this shim previously instrumented whose
     * shield has disappeared from shields.json entirely (disabled or
     * rejected upstream) — as opposed to merely changing enforce_mode,
     * which applyIfChanged()'s main loop already handles by
     * re-redefining with the other Advice class. A plain redefine with
     * no .visit() rebuilds the class from its original, un-instrumented
     * bytecode (ByteBuddy reads the original classfile via the
     * classloader each time, not the currently-mutated in-JVM version —
     * the same property that already makes the mode-flip case safe), so
     * this is a genuine revert to the class's real behavior, not an
     * approximation. Found missing, and fixed, while verifying Phase B
     * block mode: without this, disabling a live block-mode shield did
     * not actually un-block the running JVM.
     */
    private static void revertShieldsNoLongerPresent(Set<String> targetedThisTick, Instrumentation inst) {
        Iterator<Map.Entry<String, ActiveShield>> it = ACTIVE_BY_KEY.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, ActiveShield> entry = it.next();
            if (targetedThisTick.contains(entry.getKey())) continue;

            String classKey = entry.getKey();
            String className = classKey.substring(0, classKey.indexOf('#'));
            String ruleKey = entry.getValue().ruleKey;
            Class<?> loaded = findLoadedClass(inst, className);
            System.out.println("[ShieldAgent]   - " + classKey + " <- " + ruleKey + " no longer present — reverting to original bytecode");

            if (loaded != null) {
                new ByteBuddy()
                    .redefine(loaded)
                    .make()
                    .load(loaded.getClassLoader(), ClassReloadingStrategy.of(inst));
            }

            INSTRUMENTED.removeIf(k -> k.startsWith(ruleKey + "|"));
            it.remove();
        }
    }

    private static Class<?> findLoadedClass(Instrumentation inst, String className) {
        for (Class<?> c : inst.getAllLoadedClasses()) {
            if (c.getName().equals(className)) return c;
        }
        return null;
    }

    /**
     * Instruments a class on its first real definition — the piece
     * Phase A/B's already-loaded-class redefine path can never cover,
     * since there's no live Class&lt;?&gt; object yet to redefine. A
     * genuine java.lang.instrument.ClassFileTransformer operating
     * directly on raw classfile bytes (ByteBuddy's
     * redefine(TypeDescription, ClassFileLocator) + TypePool, not
     * AgentBuilder) — a different code path from the AgentBuilder
     * RedefinitionStrategy.RETRANSFORMATION API that silently no-op'd
     * earlier in this project (see the class doc above), so that
     * finding doesn't carry over here.
     *
     * Fails open by design: any exception here returns null (leave the
     * class unmodified) rather than risk breaking the application's own
     * class loading because of a bug in this shim — the same fail-safe
     * discipline as every other enforcement path in this file.
     */
    static final class ShieldClassFileTransformer implements ClassFileTransformer {
        @Override
        public byte[] transform(
            ClassLoader loader,
            String internalName,
            Class<?> classBeingRedefined,
            ProtectionDomain protectionDomain,
            byte[] classfileBuffer
        ) {
            // classBeingRedefined is non-null for a redefine/retransform
            // event, not a first-time class definition. Only the latter
            // is this transformer's job — the former is handled by
            // applyIfChanged()'s direct-redefine path, which never
            // triggers this transformer in the first place (see the
            // canRetransform=false note in premain()), but this guard
            // keeps the two paths unambiguously separate regardless.
            if (classBeingRedefined != null || internalName == null) return null;

            String className = internalName.replace('/', '.');
            List<PendingShield> pending = PENDING_BY_CLASSNAME.remove(className);
            if (pending == null || pending.isEmpty()) return null;

            try {
                // The class's own bytes alone aren't enough to resolve a
                // TypeDescription — Byte Buddy also needs to look up its
                // supertypes (e.g. java.lang.Object), which aren't in
                // classfileBuffer. Real bug hit on first verification:
                // using ClassFileLocator.Simple alone threw
                // NoSuchTypeException resolving java.lang.Object. Fixed
                // by compounding it with a classloader-backed locator for
                // everything else the class references.
                ClassFileLocator classLocator = ClassFileLocator.Simple.of(className, classfileBuffer);
                ClassFileLocator parentLocator = loader == null
                    ? ClassFileLocator.ForClassLoader.ofBootLoader()
                    : ClassFileLocator.ForClassLoader.of(loader);
                ClassFileLocator locator = new ClassFileLocator.Compound(classLocator, parentLocator);
                TypeDescription typeDescription = TypePool.Default.of(locator).describe(className).resolve();
                DynamicType.Builder<?> builder = new ByteBuddy().redefine(typeDescription, locator);

                for (PendingShield ps : pending) {
                    Class<?> adviceClass = "block".equals(ps.enforceMode) ? BlockingAdvice.class : LogOnlyAdvice.class;
                    builder = builder.visit(Advice.to(adviceClass).on(ElementMatchers.named(ps.methodName)));
                    ACTIVE_BY_KEY.put(className + "#" + ps.methodName, new ActiveShield(ps.id, ps.ruleKey, ps.enforceMode));
                    INSTRUMENTED.add(ps.ruleKey + "|" + ps.enforceMode);
                    System.out.println("[ShieldAgent]   + " + className + "." + ps.methodName + "() <- " + ps.ruleKey
                        + " (mode=" + ps.enforceMode + ") instrumented on first class load, before any caller ever saw it unshielded");
                }

                return builder.make().getBytes();
            } catch (Throwable t) {
                System.out.println("[ShieldAgent] ClassFileTransformer failed for " + className + " — leaving it unmodified (fail open): " + t);
                return null;
            }
        }
    }

    /** log_only enforcement: observe and report, never alter control flow. */
    public static class LogOnlyAdvice {
        @Advice.OnMethodEnter
        public static void enter(@Advice.Origin String origin) {
            System.out.println("[ShieldAgent] SHIELD FIRED (log-only, not blocking): " + origin);
            reportFired(origin);
        }
    }

    /**
     * block enforcement (Phase B): report the firing exactly as log_only
     * does, then throw instead of letting the original method body run.
     * Because Advice is inlined into the instrumented method itself,
     * throwing here from @Advice.OnMethodEnter skips the method body
     * entirely — the gadget call never executes — and the exception
     * propagates to the original caller exactly as if the method itself
     * had thrown it. This is a deliberately loud, unambiguous failure
     * mode (a SecurityException subclass), not a quiet default-value
     * substitution, so a caller's own error handling decides what
     * happens next rather than the shim silently faking a result.
     */
    public static class BlockingAdvice {
        @Advice.OnMethodEnter
        public static void enter(@Advice.Origin String origin) {
            System.out.println("[ShieldAgent] SHIELD FIRED (BLOCKED): " + origin);
            reportFired(origin);
            throw new ShieldBlockedException("SoftGuard shield blocked this call: " + origin);
        }
    }

    /** Thrown by {@link BlockingAdvice} to abort a shielded call. A SecurityException subclass so existing catch(SecurityException) callers see something sane. */
    public static class ShieldBlockedException extends SecurityException {
        public ShieldBlockedException(String message) {
            super(message);
        }
    }

    /**
     * Appends one NDJSON line to shield-fired.jsonl for shield-sync to
     * relay to the ingest's /shield-events — see
     * shields/README.md. Best-effort:
     * a failure here must never affect the instrumented call itself (the
     * whole point of log-only mode is that the shield never changes
     * application behavior), so every exception is swallowed, not
     * rethrown into the caller's method.
     *
     * Must be public: Advice is inlined directly into the instrumented
     * method's own bytecode, so this call executes as if written inside
     * e.g. Gadget.lookup() itself — a private method here throws
     * IllegalAccessError from the target class's context. Confirmed by
     * hitting exactly that error before making this public.
     */
    public static void reportFired(String origin) {
        try {
            Matcher m = ORIGIN_PATTERN.matcher(origin);
            if (!m.find()) return;
            String key = m.group(1) + "#" + m.group(2);
            ActiveShield shield = ACTIVE_BY_KEY.get(key);
            if (shield == null) return; // instrumented under a key we can't map back — skip rather than report garbage

            String line = "{\"rule_id\":\"" + shield.id + "\",\"fired_at\":\"" + Instant.now() + "\"}\n";
            synchronized (ShieldAgent.class) {
                try (FileWriter w = new FileWriter(FIRED_EVENTS_PATH, true)) {
                    w.write(line);
                }
            }
        } catch (Throwable t) {
            // Swallow deliberately — see method doc. Nothing to log to
            // here either without risking the same failure mode.
        }
    }
}
