grammar HLASMCrypto;

program
    : statement* EOF
    ;

statement
    : label? WS+ operation (WS+ operandList)? remark? NEWLINE
    | WS+ operation (WS+ operandList)? remark? NEWLINE
    | label? NEWLINE
    | NEWLINE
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
    : LPAREN operandList RPAREN          # NestedOperand
    | SYMBOL LPAREN operandList RPAREN   # IndexedOrMacroOperand
    | LITERAL                            # LiteralOperand
    | STRING                             # StringOperand
    | expression                         # ExprOperand
    ;

expression
    : atom (('+' | '-' | '*' | '/') atom)*
    ;

atom
    : SYMBOL
    | NUMBER
    | '*'
    ;

remark
    : WS+ ~[\r\n]*
    ;

// Lexer Rules
LITERAL : '=' '\'' (~['\r\n] | '\'\'')* '\''
        | '=' [A-Z0-9]+ '\'' (~['\r\n])* '\'' ;
STRING  : '\'' (~['\r\n] | '\'\'')* '\'' ;
SYMBOL  : [A-Z@#$_.][A-Z0-9@#$_.]* ;
NUMBER  : [0-9]+ | 'X\'' [0-9A-F]+ '\'' | 'B\'' [01]+ '\'' ;
LPAREN  : '(' ;
RPAREN  : ')' ;
WS      : [ \t]+ ;
NEWLINE : '\r'? '\n' ;
