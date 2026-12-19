// Recover MIPS functions that are reachable only through pointer tables,
// define read-only strings, then write the pseudocode of every function to
// one text file.
//
// Script arguments: OUTPUT_FILE RO_START RO_END (CODE_START CODE_END)...
// All addresses in hex.
//@category Firmware

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.TerminatedStringDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

public class DumpMips extends GhidraScript {

    private Memory mem;
    private Listing listing;
    private AddressSpace space;
    private long[][] codeRanges;

    private boolean inCode(long t) {
        for (long[] r : codeRanges) {
            if (t >= r[0] && t < r[1]) {
                return true;
            }
        }
        return false;
    }

    /** addiu sp,sp,-N : the usual first instruction of a function. */
    private boolean prologue(Address a) {
        try {
            int w = mem.getInt(a, true);
            return (w >>> 16) == 0x27bd && (w & 0x8000) != 0;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean makeFunction(Address a) {
        if (getFunctionAt(a) != null) {
            return false;
        }
        if (listing.getInstructionAt(a) == null) {
            if (listing.getInstructionContaining(a) != null) {
                return false;
            }
            new DisassembleCommand(new AddressSet(a, a), null, true)
                .applyTo(currentProgram, monitor);
        }
        if (listing.getInstructionAt(a) == null) {
            return false;
        }
        return createFunction(a, null) != null;
    }

    private int scanPointerTables() throws Exception {
        TreeSet<Long> targets = new TreeSet<>();
        for (MemoryBlock block : mem.getBlocks()) {
            if (!block.isInitialized() || block.isOverlay()) {
                continue;
            }
            long start = block.getStart().getOffset();
            byte[] buf = new byte[(int) block.getSize()];
            block.getBytes(block.getStart(), buf);
            for (int off = (int) ((4 - (start & 3)) & 3); off + 4 <= buf.length; off += 4) {
                long v = ((buf[off] & 0xffL) << 24) | ((buf[off + 1] & 0xffL) << 16)
                    | ((buf[off + 2] & 0xffL) << 8) | (buf[off + 3] & 0xffL);
                if ((v & 3) == 0 && inCode(v)) {
                    targets.add(v);
                }
            }
        }
        int made = 0;
        for (long t : targets) {
            Address a = space.getAddress(t);
            if (prologue(a) && makeFunction(a)) {
                made++;
            }
        }
        return made;
    }

    private int scanGaps() throws Exception {
        int made = 0;
        for (long[] r : codeRanges) {
            for (long t = r[0]; t < r[1]; t += 4) {
                Address a = space.getAddress(t);
                if (listing.getInstructionContaining(a) != null
                    || listing.getDefinedDataContaining(a) != null) {
                    continue;
                }
                if (prologue(a) && makeFunction(a)) {
                    made++;
                }
            }
        }
        return made;
    }

    private int defineStrings(long from, long to) throws Exception {
        int made = 0;
        long t = from;
        while (t < to) {
            Address a = space.getAddress(t);
            if (listing.getDefinedDataContaining(a) != null
                || listing.getInstructionContaining(a) != null) {
                t += 4;
                continue;
            }
            int len = 0;
            boolean ok = true;
            try {
                while (t + len < to) {
                    int b = mem.getByte(a.add(len)) & 0xff;
                    if (b == 0) {
                        break;
                    }
                    if (!(b == 9 || b == 10 || b == 13 || (b >= 0x20 && b < 0x7f))) {
                        ok = false;
                        break;
                    }
                    len++;
                }
            } catch (Exception e) {
                ok = false;
            }
            if (ok && len >= 3) {
                try {
                    listing.createData(a, TerminatedStringDataType.dataType);
                    made++;
                } catch (Exception e) {
                    // conflicting data: leave it alone
                }
                t = (t + len + 1 + 3) & ~3L;
            } else {
                t += 4;
            }
        }
        return made;
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args[0];
        long roStart = Long.parseLong(args[1], 16);
        long roEnd = Long.parseLong(args[2], 16);
        codeRanges = new long[(args.length - 3) / 2][2];
        for (int i = 0; i < codeRanges.length; i++) {
            codeRanges[i][0] = Long.parseLong(args[3 + 2 * i], 16);
            codeRanges[i][1] = Long.parseLong(args[4 + 2 * i], 16);
        }
        mem = currentProgram.getMemory();
        listing = currentProgram.getListing();
        space = currentProgram.getAddressFactory().getDefaultAddressSpace();

        println("strings defined: " + defineStrings(roStart & ~3L, roEnd));
        for (int pass = 0; pass < 4; pass++) {
            int a = scanPointerTables();
            analyzeChanges(currentProgram);
            int b = scanGaps();
            analyzeChanges(currentProgram);
            println("pass " + pass + ": from tables " + a + ", from gaps " + b);
            if (a + b == 0) {
                break;
            }
        }

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        List<Function> funcs = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            funcs.add(it.next());
        }
        int failed = 0;
        try (BufferedWriter w = new BufferedWriter(new FileWriter(outPath))) {
            for (Function f : funcs) {
                if (monitor.isCancelled()) {
                    break;
                }
                w.write("\n//==== FUNC " + f.getEntryPoint() + " " + f.getName()
                    + " size=" + f.getBody().getNumAddresses() + "\n");
                DecompileResults r = ifc.decompileFunction(f, 120, monitor);
                if (r != null && r.decompileCompleted()) {
                    w.write(r.getDecompiledFunction().getC());
                } else {
                    failed++;
                    w.write("// decompile failed: "
                        + (r == null ? "null" : r.getErrorMessage()) + "\n");
                }
            }
        }
        ifc.dispose();
        println("functions: " + funcs.size() + ", decompile failures: " + failed);
    }
}
