// Dump what Ghidra found in a binary, for rsobjdump's comparison with IDA
// and Ghidra (tools/compare/README.md). Run headless, once per binary:
//
//   analyzeHeadless PROJDIR cmp -import prog -scriptPath DIR
//       -postScript DumpGhidra.java OUT/prog.ghidra.jsonl -deleteProject
//
// (run_ghidra.ps1 does this for a folder of binaries.)
//
// Writes OUT/prog.ghidra.jsonl, one JSON object per line:
//   {"kind": "meta", ...}        Ghidra's version, image base
//   {"kind": "function", ...}    one per function: entry, address ranges,
//                                name, flags, prototype, the decompiled C
//                                (or why not), seconds
//   {"kind": "name", ...}        every label Ghidra gave an address
//                                (FUN_, DAT_, PTR_ and the rest), with
//                                the C declaration of the data there
//                                ("decl"), when there is data
//   {"kind": "done", ...}        counts (missing: the run stopped)
// and beside it prog.ghidra.types.h: Ghidra's data types as C (the
// structs, typedefs like undefined4, the decompiled C uses). Nothing here
// changes the binary.
//@category rsobjdump

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;

public class DumpGhidra extends GhidraScript {

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder b = new StringBuilder(s.length() + 16);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        b.append('"');
        return b.toString();
    }

    private Writer w;

    // The decompiled function's variables: name, type, parameter (and
    // which) or not, storage; for scoring names and types against the
    // debug information.
    private static String vars(HighFunction hf) {
        StringBuilder b = new StringBuilder("[");
        if (hf == null) {
            return "[]";
        }
        try {
            Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
            boolean first = true;
            while (it.hasNext()) {
                HighSymbol s = it.next();
                if (!first) {
                    b.append(',');
                }
                first = false;
                b.append("{\"name\":").append(q(s.getName()));
                b.append(",\"type\":").append(q(s.getDataType() == null ? null : s.getDataType().getDisplayName()));
                b.append(",\"arg\":").append(s.isParameter());
                if (s.isParameter()) {
                    b.append(",\"index\":").append(s.getCategoryIndex());
                }
                b.append(",\"storage\":").append(q(String.valueOf(s.getStorage())));
                b.append('}');
            }
        } catch (Exception e) {
            return "[{\"error\":" + q(e.toString()) + "}]";
        }
        return b.append(']').toString();
    }

    // The globals the decompiled function names, as its C has them (the
    // type and size it used: DAT_ with nothing defined there too), for
    // declaring them when compiling it.
    private static String globals(HighFunction hf) {
        StringBuilder b = new StringBuilder("[");
        if (hf == null) {
            return "[]";
        }
        try {
            Iterator<HighSymbol> it = hf.getGlobalSymbolMap().getSymbols();
            boolean first = true;
            while (it.hasNext()) {
                HighSymbol s = it.next();
                DataType dt = s.getDataType();
                if (!first) {
                    b.append(',');
                }
                first = false;
                b.append("{\"name\":").append(q(s.getName()));
                b.append(",\"decl\":").append(q(decl(dt, s.getName())));
                b.append(",\"size\":").append(s.getSize());
                try {
                    b.append(",\"ea\":").append(s.getStorage().getMinAddress().getOffset());
                } catch (Exception e) {
                    // (no address)
                }
                b.append('}');
            }
        } catch (Exception e) {
            return "[{\"error\":" + q(e.toString()) + "}]";
        }
        return b.append(']').toString();
    }

    // `T name;` for a data type, arrays and pointers to functions as C
    // writes them.
    private static String decl(DataType dt, String name) {
        if (dt == null) {
            return "undefined " + name + ";";
        }
        String dims = "";
        while (dt instanceof Array) {
            Array a = (Array) dt;
            dims += "[" + a.getNumElements() + "]";
            dt = a.getDataType();
        }
        if (dt instanceof Pointer && ((Pointer) dt).getDataType() instanceof FunctionDefinition) {
            FunctionDefinition fd = (FunctionDefinition) ((Pointer) dt).getDataType();
            StringBuilder p = new StringBuilder();
            for (ParameterDefinition pd : fd.getArguments()) {
                if (p.length() > 0) {
                    p.append(", ");
                }
                p.append(pd.getDataType().getDisplayName());
            }
            if (fd.hasVarArgs()) {
                p.append(p.length() > 0 ? ", ..." : "...");
            }
            return fd.getReturnType().getDisplayName() + " (*" + name + dims + ")(" + (p.length() == 0 ? "void" : p) + ");";
        }
        return dt.getDisplayName() + " " + name + dims + ";";
    }

    private void put(String json) throws IOException {
        w.write(json);
        w.write('\n');
    }

    @Override
    public void run() throws Exception {
        long t0 = System.currentTimeMillis();
        String[] args = getScriptArgs();
        String path = args.length > 0 ? args[0]
            : new File(currentProgram.getExecutablePath()).getName() + ".ghidra.jsonl";
        File out = new File(path);
        String base = out.getPath();
        if (base.endsWith(".jsonl")) {
            base = base.substring(0, base.length() - 6);
        }
        int timeout = args.length > 1 ? Integer.parseInt(args[1]) : 120;

        w = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8));
        put("{\"kind\":\"meta\",\"tool\":\"ghidra\",\"version\":" + q(Application.getApplicationVersion())
            + ",\"input\":" + q(currentProgram.getExecutablePath())
            + ",\"sha256\":" + q(currentProgram.getExecutableSHA256())
            + ",\"imagebase\":" + currentProgram.getImageBase().getOffset()
            + ",\"language\":" + q(currentProgram.getLanguageID().toString())
            + ",\"compiler\":" + q(currentProgram.getCompilerSpec().getCompilerSpecID().toString())
            + ",\"format\":" + q(currentProgram.getExecutableFormat())
            + ",\"pdb_loaded\":" + currentProgram.getOptions(Program.PROGRAM_INFO).getBoolean("PDB Loaded", false)
            + ",\"timeout_seconds\":" + timeout + "}");

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        opts.grabFromProgram(currentProgram);
        ifc.setOptions(opts);
        ifc.toggleCCode(true);
        // (The syntax tree too: the variables' names, types and storage.)
        ifc.toggleSyntaxTree(true);
        ifc.setSimplificationStyle("decompile");
        if (!ifc.openProgram(currentProgram)) {
            println("decompiler: " + ifc.getLastMessage());
        }

        int nFuncs = 0, nOk = 0;
        long tDec = System.currentTimeMillis();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            if (f.isExternal()) {
                continue;
            }
            nFuncs++;
            StringBuilder r = new StringBuilder();
            r.append("{\"kind\":\"function\",\"start\":").append(f.getEntryPoint().getOffset());
            r.append(",\"ranges\":[");
            boolean first = true;
            for (AddressRange ar : f.getBody()) {
                if (!first) {
                    r.append(',');
                }
                first = false;
                // (End exclusive, as IDA's.)
                r.append('[').append(ar.getMinAddress().getOffset()).append(',')
                    .append(ar.getMaxAddress().getOffset() + 1).append(']');
            }
            r.append(']');
            r.append(",\"name\":").append(q(f.getName(true)));
            r.append(",\"thunk\":").append(f.isThunk());
            r.append(",\"noreturn\":").append(f.hasNoReturn());
            r.append(",\"source\":").append(q(f.getSymbol().getSource().toString()));
            r.append(",\"convention\":").append(q(f.getCallingConventionName()));
            r.append(",\"prototype\":").append(q(f.getPrototypeString(false, false)));
            long t = System.currentTimeMillis();
            try {
                DecompileResults res = ifc.decompileFunction(f, timeout, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    r.append(",\"c\":").append(q(res.getDecompiledFunction().getC()));
                    r.append(",\"c_prototype\":").append(q(res.getDecompiledFunction().getSignature()));
                    r.append(",\"vars\":").append(vars(res.getHighFunction()));
                    r.append(",\"globals\":").append(globals(res.getHighFunction()));
                    nOk++;
                } else {
                    r.append(",\"error\":").append(q(res == null ? "no result" : res.getErrorMessage()));
                }
            } catch (Exception e) {
                r.append(",\"error\":").append(q(e.toString()));
            }
            r.append(",\"seconds\":").append((System.currentTimeMillis() - t) / 1000.0);
            r.append('}');
            put(r.toString());
        }
        tDec = System.currentTimeMillis() - tDec;
        ifc.dispose();

        int nNames = 0;
        SymbolIterator si = currentProgram.getSymbolTable().getAllSymbols(true);
        while (si.hasNext()) {
            Symbol s = si.next();
            if (s.isExternal() || !s.getAddress().isMemoryAddress()) {
                continue;
            }
            String d = null;
            if (s.isPrimary() && s.getSymbolType() != SymbolType.FUNCTION) {
                Data data = getDataAt(s.getAddress());
                if (data != null && data.isDefined()) {
                    d = decl(data.getDataType(), s.getName());
                }
            }
            put("{\"kind\":\"name\",\"ea\":" + s.getAddress().getOffset() + ",\"name\":" + q(s.getName(true))
                + ",\"type\":" + q(s.getSymbolType().toString()) + ",\"primary\":" + s.isPrimary()
                + (d == null ? "" : ",\"decl\":" + q(d)) + "}");
            nNames++;
        }

        boolean typesOk = false;
        try (Writer tw = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(base.replaceAll("\\.ghidra$", "") + ".ghidra.types.h"), StandardCharsets.UTF_8))) {
            DataTypeManager dtm = currentProgram.getDataTypeManager();
            DataTypeWriter dtw = new DataTypeWriter(dtm, tw, false);
            // (Which `write` there is changed between versions: by
            // reflection, so that the script compiles with any of them.)
            List<DataType> all = new ArrayList<>();
            dtm.getAllDataTypes(all);
            try {
                DataTypeWriter.class.getMethod("write", List.class, ghidra.util.task.TaskMonitor.class)
                    .invoke(dtw, all, monitor);
            } catch (NoSuchMethodException e) {
                DataTypeWriter.class.getMethod("write", DataTypeManager.class, ghidra.util.task.TaskMonitor.class)
                    .invoke(dtw, dtm, monitor);
            }
            typesOk = true;
        } catch (Exception e) {
            println("types: " + e);
        }

        put("{\"kind\":\"done\",\"functions\":" + nFuncs + ",\"decompiled\":" + nOk + ",\"names\":" + nNames
            + ",\"types\":" + typesOk + ",\"decompile_seconds\":" + tDec / 1000.0
            + ",\"seconds\":" + (System.currentTimeMillis() - t0) / 1000.0 + "}");
        w.close();
    }
}
