grammar HLASMCrypto;

program
    : statement* EOF
    ;

statement
    : label WS+ operation (WS+ operandList)? remark? NEWLINE
    | WS+ operation (WS+ operandList)? remark? NEWLINE
    | label remark? NEWLINE
    | WS? NEWLINE
    ;

label
    : SYMBOL
    ;

operation
    : SYMBOL
    ;

operandList
    : operand (',' operand)*
    ;

operand
    : SYMBOL '=' operand                 # KeywordOperand
    | LPAREN operandList RPAREN          # NestedOperand
    | SYMBOL LPAREN operandList RPAREN   # IndexedOrMacroOperand
    | NUMBER? SYMBOL STRING              # TypedConstantOperand
    | LITERAL                            # LiteralOperand
    | STRING                             # StringOperand
    | expression                         # ExprOperand
    ;

expression
    : atom (('+' | '-' | '*' | '/' | '|' | '&') atom)*
    ;

atom
    : SYMBOL
    | NUMBER
    | '*'
    | LPAREN expression RPAREN
    ;

remark
    : WS+ (~NEWLINE)*
    ;

// Lexer Rules
LITERAL : '=' '\'' (~['\r\n] | '\'\'')* '\''
        | '=' [A-Za-z0-9]+ '\'' (~['\r\n] | '\'\'')* '\''
        | '=' [A-Za-z0-9]+ '(' ~[)\r\n]* ')' ;
STRING  : '\'' (~['\r\n] | '\'\'')* '\'' ;
SYMBOL  : [A-Za-z@#$_.][A-Za-z0-9@#$_.]* ;
NUMBER  : [0-9]+ | [Xx] '\'' [0-9A-Fa-f]+ '\'' | [Bb] '\'' [01]+ '\'' ;
LPAREN  : '(' ;
RPAREN  : ')' ;
WS      : [ \t]+ ;
NEWLINE : '\r'? '\n' ;
OTHER   : . ;
