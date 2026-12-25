# Third-party material

The MIT licence in `LICENSE` covers this project's own work. This file lists what it includes and builds on.

## Label tables (GNU General Public License)

The folder [`Nut/data/labels`](Nut/data/labels) is **not** under the MIT licence. Its two tables are data
that the setup script reads, under the GNU General Public License, version 2 or later
([`COPYING.txt`](Nut/data/labels/COPYING.txt)). Keep the licence and the notices in the files when you pass
them on.

- `SYSTEMLABELS.TXT`: names and addresses of the HP-41 mainframe entry points, the timer, the printer and
  the extended functions. Copyright (c) 2008 Meindert Kuipers. Copied unmodified from
  [mjakuipers/ROMHandler](https://github.com/mjakuipers/ROMHandler), commit ceaa4f7 (5 February 2026). Its
  header says that the labels were partly taken from Warren Furlow's V41 sources, and the printer labels
  from Doug Wilder's printer study. The names themselves are HP's.
- `XFUNCTIONS-1A.TXT`: the extended functions part of that table, moved by this project to the addresses of
  ROM revision 1A.

## Sources of facts

Nothing was copied from these:

- HP's instruction table for the VASM assembler, and HP's VASM listing of the extended functions ROM
  (released by PPC as "NOMAS", not manufacturer supported): mnemonics, encodings and test material. Neither
  is included.
- HP's VASM listing of the HP-41C mainframe, in the retyped version at
  <https://literature.hpcalc.org/community/hp41-vasm-gff-remake.pdf>: its notes on which registers a routine takes
  were used to check the inferred inputs, and its notes on the status bits for the names of S10-S13.
- Eric Smith's [nonpareil](https://github.com/brouhaha/nonpareil) simulator: used to check behaviour that
  HP's table leaves open, such as the G register with the pointer at digit 13, `C=DATA`, the bank switch
  instructions and what the timer chip's registers do.

## ROM images

None are included. The calculator ROMs are copyrighted by their owners and are not covered by this licence.

HP and HP-41 are names of their respective owner. This project is not affiliated with HP, the NSA or the
Ghidra project.
