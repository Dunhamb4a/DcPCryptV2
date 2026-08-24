{ begin dcp.inc }

{ Delphi version detection for DcPCrypt V2 }
{ Updated for Delphi 12.2 Athens and Delphi 13 Florence compatibility }

{$IF CompilerVersion >= 23}
  {$DEFINE DELPHIXE2_UP}
  {$POINTERMATH ON}
{$IFEND}

{$IF CompilerVersion >= 33}
  {$DEFINE DELPHI10_3_UP}  { Delphi 10.3 Rio - NEXTGEN removed }
{$IFEND}

{$IF CompilerVersion >= 35}
  {$DEFINE DELPHI11_UP}    { Delphi 11 Alexandria }
{$IFEND}

{$IF CompilerVersion >= 36}
  {$DEFINE DELPHI12_UP}    { Delphi 12 Athens }
{$IFEND}

{$IF CompilerVersion >= 36.1}
  {$DEFINE DELPHI12_2_UP}  { Delphi 12.2 Athens }
{$IFEND}

{$IF CompilerVersion >= 37}
  {$DEFINE DELPHI13_UP}    { Delphi 13 Florence }
{$IFEND}

{ end dcp.inc }