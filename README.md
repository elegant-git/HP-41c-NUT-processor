# Nut: HP-41 processor module for Ghidra

Disassembles and decompiles the machine code ("MCODE") in the ROMs of the HP-41C, CV and CX and their
plug-in modules in [Ghidra](https://github.com/NationalSecurityAgency/ghidra). The processor is HP's Nut; the
calculator was called Coconut inside HP.

| ROM | What you get |
|---|---|
| **HP-41C/CV mainframe** (NUT0-NUT2) | 9,736 instructions in 708 functions, 634 of them with HP's own name; all calculator commands named from the ROM's function table; typed register inputs for 526 of them |
| **HP-41CX mainframe** (XNUT0-XNUT2) | The same, with the parts that HP changed for the CX taken into account |
| **Extended functions** (revision 1A) | All 48 functions, and HP's labels carried over from the VASM listing of a later revision |
| **Any other plug-in ROM** | Functions named from the ROM's own function table, user programs shown step by step, bank switching as overlays |

A companion to [HP_Saturn_ROM](https://github.com/elegant-git/HP_Saturn_ROM), which does this for the HP48GX and
HP-71B.

No ROM images are included. You need dumps of your own calculator's ROMs.

## What it looks like

The listing uses HP's mnemonics, as in HP's VASM listings:

```
R^SUB    rom:14ed  04E       C=0      W
         rom:14ee  270       DADD=C
         rom:14ef  038       C=DATA
         rom:14f0  0AE       AC EX    W
         rom:14f1  078       C=REGN   1
         rom:14f2  028       REGN=C   0
         rom:14f3  0B8       C=REGN   2
         ...
```

The decompiler's view of the stack commands. `R_SUB` is HP's `R^SUB`:

```c
void R_SUB(void)                    /* X<>Y
                                       function code 71 */
{
  C.w = stk_T;                      void X<>Y(void)
  stk_T = stk_Z;                    {
  stk_Z = stk_Y;                      C.w = stk_X;
  stk_Y = stk_X;                      stk_X = stk_Y;
  A.w = stk_X;                        A.w = stk_Y;
  stk_X = C.w;                        stk_Y = C.w;
  return;                             NFRPR();
}                                     return;
                                    }
```

`%` subtracts 2 from the exponent of Y, then multiplies by X. `STO*` multiplies the register at the address in the X
field of N. Their inputs and types are worked out from the code:

```c
/* %                                    /* ST*
   function code 4C                        function code 94 */
   entered in decimal mode with
   N = stack X and A = stack Y ... */   void STO_(hpnum B,hpnum M,regaddr N_x)

void PCT(hpnum A,hpnum N)               {
                                          SEPXY(B,M);
{                                         MP2_10(A,C);
  A.f.x = bcd_sub(A.f.x,1,3);             NFRST(C,N_x);
  A.f.x = bcd_sub(A.f.x,1,3);             return;
  C = N;                                }
  MP2_10(A,N);
  NFRX(C);
  return;
}
```

All of this is the decompiler's own output; only the comment of `%` was shortened.

## Requirements

| | |
|---|---|
| **Ghidra 12.x** | [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases). Tested on 12.2. |
| **JDK** | The version Ghidra asks for: 25 for Ghidra 12.2. |

## Install

1. Download [`ghidra_Nut.zip`](ghidra_Nut.zip). Do not unzip it.
2. In Ghidra's project window choose **File > Install Extensions**, press **+**, select the zip, make sure
   **Nut** is ticked, and restart Ghidra.
   The zip is labelled for 12.2. Another 12.x version warns about that. Accept it, or edit the `version=` line
   in `Nut/extension.properties` and run `python build.py`.

Ghidra compiles the language the first time it is used, which takes a few seconds.

Manual alternative: unzip and copy the `Nut` folder to `<ghidra>/Ghidra/Processors/`, then restart. Use one
way or the other, not both.

**Upgrading:** in **File > Install Extensions**, untick **Nut**, restart, then install the new zip and restart again. If
you copy the folder by hand, Ghidra may go on using the old compiled scripts; delete `osgi/compiled-bundles` in your
Ghidra settings folder to prevent that.

## Load the mainframe

1. Put the three ROM files in one folder, with names that differ only in the page number: `NUT0.ROM`,
   `NUT1.ROM`, `NUT2.ROM`, or `XNUT0.ROM` and so on for the CX.
2. **File > Import File**, pick the file for page 0. Format **Raw Binary**, language **Nut**, compiler
   **default**. Leave the base address at 0.
3. Open it in the CodeBrowser and answer **No** to "analyze now?".
4. **Window > Script Manager**, category **HP41**, run **HP41SetupROM.java**. It adds the files for pages 1 and 2
   by itself, names the pages `ROM0`, `ROM1` and `ROM2`, and takes about 20 seconds. Until then page 0 is called `rom`.
5. Press **G** and go to a name (`X<>Y`, `R^SUB`, `NFRPU`) or an address (`14ED`).

Addresses are the real Nut addresses, counted in words. The `rom:` in front of them is the address space, as opposed
to `regs:` for the data registers, and is the same for every page. Auto-analysis is not needed, and does no harm.

**File format:** 16-bit words, high byte first, 8192 bytes for a 4K page. The setup checks the checksum of
every page and tells you when it is wrong. `HP41AddModule.java` also reads files with the bytes swapped, and
packed files of 5120 bytes a page.

## Add a plug-in ROM

Run **HP41AddModule.java** with the mainframe open. It asks for the file, the page and the bank, then runs the
setup again.

| ROM | Page | Bank |
|---|---|---|
| A module in a port | 8 to F, usually 8 | 1 |
| Card reader | E | 1 |
| Take-over ROM: service module, diagnostic ROM | 4 | 1 |
| Timer ROM | 5 | 1 |
| Printer, HP-IL | 6, 7 | 1 |
| HP-41CX extended functions | 3 | 1 |
| Further banks of a switched ROM | the page they share | 2 to 4, become overlays |

Page 4 belongs to no port. The mainframe calls address 4000 at every wake-up, so that a ROM there, such as HP's service
module, can take over the calculator. HP calls that entry `DIAGNOSTIC`. With no ROM there the word reads as 0 and the call returns
at once. The printer ROM of the HP-IL module also moves to page 4 when its switch disables it.

Ghidra can name a call only if there is memory at its target. So the setup adds blocks of one word, such as
`ROM4000_absent`, for `DIAGNOSTIC` and for the printer's entry points `PRT1` to `PRT15` while pages 4 and 6 are not loaded.
`HP41AddModule.java` removes them when you add the real page. Opening one shows `halt_baddata()`, because there is no code.

Each port has two pages: port 1 is 8 and 9, port 2 is A and B, port 3 is C and D, port 4 is E and F.

### An 8K ROM: two pages (PPC ROM)

An 8K module fills both pages of its port: the lower 4K goes to page 8, the upper 4K to page 9. Both are visible to
the calculator at the same time, so **both are bank 1**.

**One 8K file** (16,384 bytes, or 10,240 packed): run `HP41AddModule.java` once.

| Asked for | Enter |
|---|---|
| File | the 8K file |
| Page | `8` |
| Bank | `1` |

The script puts the second half at page 9 by itself. The memory blocks are named after the file, with `_0` and
`_1` added.

**Two 4K files** (8,192 bytes each): run `HP41AddModule.java` twice.

| Run | File | Page | Bank |
|---|---|---|---|
| 1 | lower 4K | `8` | `1` |
| 2 | upper 4K | `9` | `1` |

After the first run, functions that are in the other half show "not loaded" in their comment. The second run
fills them in.

The two halves usually have different XROM numbers, and the console shows them, so you can see that they are the
right way round. For the PPC ROM, expect XROM 10 and XROM 20. It consists mostly of user programs, so look at the
step comments at the `prgm_...` labels rather than at the decompiler. The PPC ROM itself was not tested; these steps were
tested with the two lower banks of the Advantage Pac, as one file and as two.

### A bank-switched ROM (Advantage Pac)

A bank-switched ROM has more pages than its port has room for. Two or more of them share one page address, and the
ROM switches between them with `ENROM1`, `ENROM2` and so on. The Advantage Pac has 12K: one lower page, and
two banks for the upper page. Run `HP41AddModule.java` three times:

| Run | File | Page | Bank |
|---|---|---|---|
| 1 | lower (`AdvL1`) | `8` | `1` |
| 2 | upper, bank 1 (`AdvU1`) | `9` | `1` |
| 3 | upper, bank 2 (`AdvU2`) | `9` | `2` |

The console should then show XROM 22 for page 8, XROM 24 for page 9, and "no function table" for the second bank,
which is normal.

Or all three in one headless command:

```
analyzeHeadless <dir> <project> -import NUT0.ROM -processor Nut:BE:16:HP41 -loader BinaryLoader \
    -noanalysis -postScript HP41AddModule.java /roms/AdvL1.rom 8 /roms/AdvU1.rom 9 /roms/AdvU2.rom 9 2
```

**Finding bank 2 in Ghidra.** Two pages cannot have the same address, so banks 2 to 4 become overlays: address
spaces of their own, named after the file. In the Memory Map (**Window > Memory Map**) the second upper bank is
`AdvU2_bank2`, and its addresses are written `AdvU2_bank2::9000`. Double-click the block's start address to go there, or press **G**
and type that address. Plain `9000` is always bank 1.

**What to know about the second bank:**

- "page 9 is already in use" means that the bank was entered as 1. Run the script again with bank 2.
- The second bank has no function table, so part of it stays undefined. Press **D** where code continues.
- Calls from other pages go to bank 1, because the script does not track which bank is switched on. After an
  `ENROM2`, look up the target address in the overlay yourself.
- At most three overlay banks fit in one program.
- One file holding all banks after each other cannot be added in one go, since its pages would be placed at
  8, 9 and A. Split it into 4K files first.

### A plug-in ROM on its own

A plug-in ROM can also be imported on its own (Raw Binary, base address 8000 for page 8, then
HP41SetupROM.java), but the mainframe makes a big difference: names for its routines, and knowing what they
do to the pointer.

### Your own names and comments

You can run the setup again at any time, for example after adding a module. It rebuilds everything and then puts back what
is yours: names, comments of every kind, signatures from **Edit Function**, renamed or retyped local variables, and code
(**D**) or data that you defined where the setup had none. The last line in the console says how much that was, and names
anything it could not keep. Not kept: labels, comments and functions that you *deleted* come back, and so do changed
references, flow overrides and equates.

If you changed a comment of the setup, your version stays. To get HP's name back, delete yours and run the setup again.
In a program from a version before December 25, 2026, code and data that you defined yourself are not kept the first time.

### Headless

```
analyzeHeadless <dir> <project> -import NUT0.ROM -processor Nut:BE:16:HP41 -loader BinaryLoader \
    -noanalysis -postScript HP41AddModule.java /roms/EXTFN-1A.ROM 8
```

`HP41AddModule.java` takes `file page [bank]`, repeated for more files. For the mainframe alone use
`-postScript HP41SetupROM.java`.

## Reading the output

### The stack and the status registers

Data memory is the address space `regs`, one address for each 56-bit register. Chip 0 holds the user's stack
and the system's own registers:

| Address | Name | Use |
|---|---|---|
| 0-3 | `stk_T`, `stk_Z`, `stk_Y`, `stk_X` | The stack. X is register 3, T is register 0 |
| 4 | `stk_L` | LAST X |
| 5-8 | `alpha_M` ... `alpha_P` | The ALPHA register |
| 9, 10 | `reg_Q`, `reg_append` | Scratch |
| 11, 12 | `reg_a`, `reg_b` | Return stack and program counter |
| 13 | `reg_c` | Statistics registers, R00 and `.END.` |
| 14 | `reg_flags` | Flags 0-55 (HP's register d) |
| 15 | `reg_e` | Key assignment map, line number |

Look for cross references to `stk_X` to see every routine that touches X directly. Many arithmetic commands do
not: before a command with function code 40-6F runs, the mainframe checks that X is a number and leaves it in
the CPU register `N`. For codes 40-4F (`+`, `-`, `X<Y?` ...) it also leaves Y in `A`. The commands'
comments say so. Their results go back to the stack in `NFRX` and its relatives.

### CPU registers

A, B, C, M and N have 14 digits, digit 0 on the right. In Ghidra each is 8 bytes, in two parts:

| In the decompiler | In the module's source | Digits | HP's field |
|---|---|---|---|
| `C.w` or `C` | `C` | all | W |
| `C.f.x` | `C_x` | 2-0 | X (exponent; digit 2 alone is XS) |
| `C.ms` | `C_ms` | 13-3 | S (digit 13) and M (12-3) |
| `C.w._4_2_` | `C_adr` | 6-3 | The address that `CXISA`, `GOTOC` and `STK=C` use |

There are four zero bits above X, so digit 3 starts at bit 16.

Each register is a variable of the type `nutreg`, a union in the Data Type Manager, at a fixed place in the memory block
`CPU`. `LDI 8` reads `C.f.x = 8`. Some forms need explaining:

- `C.f` without `.x` is the whole register, like `C.w`. The decompiler picks one or the other.
- `CONCAT62(C.ms,C.f.x - 1) & 0xffffffffffff0fff` is still there in some places. It joins the two parts, here `C.ms` unchanged
  and X minus 1, and the mask keeps X at three digits. It means `C.f.x = C.f.x - 1`.
- `::C` is the register itself, in a routine where the decompiler also made a local copy called `C` to pass to a call.
- A name such as `C_x` in a signature is a parameter that uses only that part.

`ST` holds the status bits S0-S7, as fields: `if (ST.S2 != 0)` is `?S2=1`, and `ST.S2 = 1` is `S2= 1`. S8-S13 are separate.
Four of them always mean the same:

| Bit | Meaning when set |
|---|---|
| `S10_ROM` | The program pointer is in ROM |
| `S11_push` | Stack lift is enabled |
| `S12_private` | The program is private |
| `S13_running` | A program is running |

S0-S7 are reused all the time. Often they hold eight of the 56 user and system flags, which are in register 14: after
`C=REGN 14`, `ST=C` it is flags 48-55 (HP's status set 0), and with an `RCR` between them other flags. The setup follows that, and
says so before the instruction, in the listing and in the decompiler:

```c
/* S7 = flag 48, ALPHA mode */
```

It does so only where it can prove it, for about a fifth of the places in the mainframe. Without such a comment the bit may
be a flag or something private to the routine. A routine that sets a bit without storing `ST` back only borrows it, and gets no comment.
Where the selected chip is unknown, register 14 is taken to be that of chip 0.

These registers are global variables in the decompiler, since Nut routines hand over everything in them. The
pointers P and Q and the selected data address (`DADD`) are treated as local, so that not every `PT= 3` is shown.
`in_P` or `extraout_P` means: the value it had on entry, or that the last call left. To see every assignment,
choose the compiler **all state visible** when importing.

### Inputs and data types

Nut routines have no declared parameters. The setup works them out: it follows every digit of A, B, C, M, N and G from the
start of a routine to the places where it is used, through copies, rotations and calls. A digit that is used before the
routine sets it is an input, and how it is used gives the type. The input becomes a parameter that has the name of
its register, so the body reads as before and every call shows what is passed: `MP2_10(A,C)`.

| Type | What it is |
|---|---|
| `hpnum` | A number: sign, ten-digit mantissa and exponent in a whole register |
| `hpsignexp`, `hpmantissa` | The two halves of HP's 13-digit form: sign and exponent in one register, mantissa in another |
| `hpval` | Goes to the stack without arithmetic: a number or an alpha string |
| `memaddr` | A program address in digits 3-0: byte in digit 3, register in digits 2-0 |
| `regaddr` | A register address in the X field |
| `romaddr` | A ROM address in digits 6-3 |
| `bin12`, `hpbyte` | A binary number in the X field, or in digits 1-0 only |
| `lcdchar` | A character in G |
| `ptrdigit` | The pointer P or Q, when callers use different values |
| `hpreg` | Used, but the use does not tell what it is |
| `alpha7`, `hpflags`, `datareg` | The ALPHA registers, the flags register, and the other named data registers |
| `nutreg` | A CPU register, whole or in parts. The types above for whole registers are based on it |
| `nutstatus` | The status bits S0-S7 |

- The evidence is the comment of each parameter (**Edit Function**, or hover over it): `digits 3-0: binary arithmetic, data address`.
- Inputs that are not in the signature are in the routine's comment: `also reads: status S5; P = 3; chip 0 selected`.
- An assignment to a parameter is an assignment to the register, and it is still there when the routine returns.
- Outputs are not worked out; the return type is always `void`.
- Where one digit is used both as a number and as an address, the console and the parameter comment say so.
- The types are in the Data Type Manager under **HP41**, and in the archive **hp41** for other programs.

If you know better, change the signature with **Edit Function**. The setup keeps it.

### Pointer fields

What `A=C WPT` does depends on the pointer. The setup follows the pointer through all routines and calls, and
where the value is certain the decompiler shows plain expressions. Elsewhere you see `get_digit(A,P)` (field PT),
`get_low_digits(A,P)` (WPT), `get_digits(A,P,Q)` (PQ) and their `set_` counterparts. "Certain" refers to the ROMs
that are loaded: a module you have not loaded could call a mainframe routine with another pointer.

### Decimal mode

`bcd_add(x,y,n)` and `bcd_sub(x,y,n)` are n-digit decimal arithmetic, and `bcd_add_w`, `bcd_sub_w` the same for a whole
register; `add_w`, `sub_w`, `shl_w` and `shr_w` are the hexadecimal versions and digit shifts. Which mode
applies is followed like the pointer. A few routines are called in both modes; they are shown as hexadecimal, with
the comment "adder mode differs between callers".

### Carry, GOTO and GOSUB

An instruction that does not set the carry clears it. So `GONC` after such an instruction always jumps, and HP's
assembler wrote it as `GOTO`. The module does the same: `GOTO`, `GOSUB` and `GOLONG` always act, `GONC`, `GSUBNC` and
`GOLNC` only appear where the carry can be set. A `GOC` where it cannot be set does nothing.

### Calls with a twist

| In the listing | What it is |
|---|---|
| `GOSUBR`, `GOLR` | Port-independent call and jump inside the same 1K, HP's `GOSUB GOSUB` and `GOSUB GOLONG` followed by `DEF`. Three words, shown as one instruction. `GOSUBRH`, `GOLRH` also set hexadecimal mode |
| `GOSUB0`-`GOSUB3`, `GOL0`-`GOL3` | The same, to a given 1K of the page |
| `C=A`, `A=B`, `B=C` | HP's two-word macros (`AC EX` + `A=C` and so on) |
| `if (skip_return())` | The routine can return to the next word or to the one after it. `NEXT1` does that: the next word is for the backspace key |
| Text after `GOSUB MESSL` | The message, shown as a comment |
| A word after `GOSUB ERROR` | The address of the error message, with its text |
| A call to `0x7...` | HP-IL ROM. The extended functions use it for mass storage; load it at page 7 to see more |

Jumps to another routine appear as calls followed by `return`.

### Display, timer and card reader

`C=REGN` and `REGN=C` also talk to the peripheral that `PFAD=C` has selected. Where the display is selected they get
HP's display mnemonics (`SRSABC`, `FLLDA`, `RABCL` ...) and read as `lcd_SRSABC(C)`. The same goes for the timer and
the card reader. None of the ROMs tested here use the timer or card reader this way, so those two are untested.

### User programs in ROM

Programs in user language get one comment per step, such as `LBL "MEDIT"`, `XROM 22,46 MSIJ`, `GTO 05`, with the names of
the functions of all loaded ROMs.

## How it was checked

- **Semantics:** 379 instruction words, every register, pointer, status and digit operation, were run in
  Ghidra's emulator with random registers in 10,674 cases and compared with a separately written model that
  works digit by digit. No differences. The test is [`Nut/dev/TestSemantics.java`](Nut/dev/TestSemantics.java).
- **Against HP's listing:** the extended functions ROM (1A) was compared with a scanned VASM listing of a
  later revision, as far as text recognition could read it. All 204 branches that could be compared go to the label that
  HP names. No mnemonic disagreed: the ones the comparison could not match by itself were looked at one by one, and all
  are misread characters or HP's macros. About 40% of the listing's lines could not be compared, because they were
  unreadable or belong to code that differs between the revisions.
- **Inputs:** compared with HP's own notes for 87 routines (71 in the mainframe listing, the rest in the extended functions
  listing). For 84 of them the setup finds every register that HP names, for 58 exactly the same digits, and for
  14 it lists additional registers. The other three: `RG9LCD` loads the register itself, `ENRGAD` reads A where HP's
  comment says C, and `NLT020` continues in the printer ROM, which was not loaded.
- **Against a second decoder:** all instructions in all ROM sets were compared with an independent decoder.
- **Labels:** the function names stored in the ROM agree with HP's labels at the addresses in its function table, and
  every mainframe label tried as a starting point leads to valid code.
- **Decompiler:** every function of each ROM set decompiles without failure.

One correction to HP's instruction table: it gives octal 1044 as the base of `HPL=CH`. The listing assembles
`HPL=CH 1` as 0144, so the base is 0044, and the module uses that.

## Known limits

- The return stack has four levels; that the fifth push loses the oldest address is not modelled.
- Known processor bugs, such as the pointer set to 13 right before `G=C`, are not modelled.
- Second banks have no function table. Code in them is found from the port-independent calls in the bank and
  from HP's conventions, so some of it stays undefined: in the Advantage about 40% of the second bank is
  disassembled. Press **D** at an address to go on by hand.
- The bank that is active is not tracked: calls from other pages go to bank 1.
- A name such as `func_0x3115` in the decompiler is a call to a page that is not loaded. In the CX these are mostly in page 3,
  its own extended functions ROM: add that with `HP41AddModule.java`.
- The adder mode is unknown for a few percent of the arithmetic instructions. Unknown is shown as hexadecimal.
- A mainframe routine is shown in the adder mode that the mainframe uses it in. Where a module calls it in the other
  mode, its comment says so.
- Types are inferred. More than a third of the inputs only get the general type `hpreg`, and inputs that matter only on a rare
  path are listed like any other.
- A, B, C, M, N and ST are memory to Ghidra, so its register windows and register search do not know them.
- The mainframe labels are for the C and CV. In the CX, labels inside changed code are left out unless something
  still goes there. The CX's own additions have no HP names.
- The main loop is one large piece of code that many routines run into. Functions there (`NFRPU`, `WKUP20`,
  `NOPRT`) decompile to several hundred lines, partly the same.
- HP's names contain characters that C does not allow; the decompiler shows some of them as `_` (`R^SUB` becomes `R_SUB`).
- Tested without a window, on Linux. The extension was installed with Ghidra's own installer code.

## Files

| | |
|---|---|
| `ghidra_Nut.zip` | The extension to install, made by `build.py` |
| `Nut/data/languages` | The processor description. `nut.slaspec` is the main file; the two `.sinc` files are generated |
| `Nut/data/labels` | HP's labels, with their own licence |
| `Nut/data/typeinfo` | The data types as an archive |
| `Nut/ghidra_scripts` | `HP41SetupROM.java`, `HP41AddModule.java` |
| `Nut/dev` | The generators for the `.sinc`, `.cspec` and `.gdt` files, and the semantics test |

After a change to the generators: `python Nut/dev/gen_fields.py`, `python Nut/dev/gen_slaspec_tables.py`,
`python Nut/dev/mkcspec.py`, then `python build.py`.

## Licence and credits

MIT, see [LICENSE](LICENSE). The label tables in `Nut/data/labels` are under the GPL, version 2 or later. They are mostly
the work of Meindert Kuipers ([ROMHandler](https://github.com/mjakuipers/ROMHandler)), Warren Furlow and Doug Wilder.
[THIRD_PARTY.md](THIRD_PARTY.md) has the details.

HP and HP-41 are names of their respective owner. This project is not affiliated with HP, the NSA or the Ghidra
project.
