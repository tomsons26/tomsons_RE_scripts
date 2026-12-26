#
# Incrimental Link Jump definer
# by tomsons26
# Defines every incirmental linking created jump and the function it jumps to as a function
#
# This script currently assumes the specific pattern is:
#   Jumps are at start of binary
#   Starts with CC's
#   Has jumps with no alignment or padding
#   Ends with CCs
#
#   this may not be true for all MSVC incrimental linker made binaries
#
# Load binary with autoanalysis DISABLED and run this script FIRST
#   this is important so that functions that are in the list get defined correctly
#   if this is done post autoanalysis that may interfere with bias'es IDA has decided on function sizes and starts

import idc
import idaapi
import ida_ua
import ida_ida
import ida_bytes
import ida_funcs
import ida_funcs

# TODO if you load the binary with the PE header included this will be wrong
# in that case need to fetch .text segment start
# i'd implement it but ida's segment functions are buggy and very annoying to use
start_ea = idaapi.inf_get_min_ea()
# TODO likewise as with start should fetch .text segment end not binary end cause there's no point of looking that far
end_ea = ida_ida.inf_get_max_ea()

# i don't need 64 bit support for this, this likely needs changing for 64-bit
JMP_SIZE = 5
PATTERN = "CC CC CC CC CC"

# incrimental linking jump ends with JMP_SIZE of int 3's
# as i don't know the exact inc link jump generation behaviors trying 4 times of JMP_SIZE to account for any oddities
ccs_ea = ida_bytes.find_bytes(PATTERN, start_ea, range_end=end_ea + (JMP_SIZE * 4))

if ccs_ea != ida_idaapi.BADADDR:
    # incrimental linking jump ends with jump size or more of int 3's
    cce_ea = ida_bytes.find_bytes(PATTERN, ccs_ea + JMP_SIZE, range_end=end_ea)

    if cce_ea != ida_idaapi.BADADDR:
        print("CC start found at 0x%X, CC end found at 0x%X" % (ccs_ea, cce_ea))
    
        # walk the list backwards so ida doesn't overshoot any function
        ea = cce_ea - JMP_SIZE
        while ea > ccs_ea:
            #print("0x%X" % ea)
            
            # make sure its really a jump before doing anything
            if idc.get_wide_byte(ea) == 0xE9:
                # make the jump a function
                ida_ua.create_insn(ea) # needed else IDA refuses to make this a function..
                ida_funcs.add_func(ea, ea + JMP_SIZE)
                
                # make the function it jumps to a function
                target_ea = idc.get_operand_value(ea, 0)
                #   here however create_insn doesn't seem to be needed
                #   and it still makes it a function, logical huh?...
                #   enable it if you want but it makes the process 20 times slower
                #ida_ua.create_insn(target_ea) 
                ida_funcs.add_func(target_ea)
            else:
                print("FAILURE No E9 at 0x%X" % ea)
                break

            ea = ea - JMP_SIZE
    else:
        print("end %s not found" % PATTERN)
else:
    print("start %s not found" % PATTERN)
