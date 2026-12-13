using System.Diagnostics;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace BACnetToolbox.Scripting;

/// <summary>A script callback ran past its time limit and was stopped.</summary>
public sealed class ScriptTimeoutException : Exception
{
    public ScriptTimeoutException()
        : base("The script ran past its time limit.")
    {
    }

    public ScriptTimeoutException(string message)
        : base(message)
    {
    }

    public ScriptTimeoutException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Time limit for script code. Every loop body, method and local function in a script starts with a call to
/// <see cref="Check"/> (inserted when the script is compiled), so a runaway loop throws instead of hanging the
/// device. The limit applies per callback, on the thread running it.
/// </summary>
public static class ScriptGuard
{
    [ThreadStatic]
    private static long _deadline;

    /// <summary>Throws <see cref="ScriptTimeoutException"/> once the current callback's time is up.</summary>
    public static void Check()
    {
        if (_deadline != 0 && Stopwatch.GetTimestamp() > _deadline)
        {
            throw new ScriptTimeoutException();
        }

        // Runaway recursion: stop before the stack overflows (which would end the whole process).
        if (!System.Runtime.CompilerServices.RuntimeHelpers.TryEnsureSufficientExecutionStack())
        {
            throw new ScriptTimeoutException("The script recursed too deep.");
        }
    }

    /// <summary>Run <paramref name="action"/> with a time limit (nested calls keep the outer limit).</summary>
    internal static void Run(TimeSpan limit, Action action)
    {
        var outer = _deadline;
        if (outer == 0)
        {
            _deadline = Stopwatch.GetTimestamp() + (long)(limit.TotalSeconds * Stopwatch.Frequency);
        }

        try
        {
            action();
        }
        finally
        {
            _deadline = outer;
        }
    }

    internal static async Task RunAsync(TimeSpan limit, Func<Task> action)
    {
        var outer = _deadline;
        _deadline = Stopwatch.GetTimestamp() + (long)(limit.TotalSeconds * Stopwatch.Frequency);
        try
        {
            await action().ConfigureAwait(true);
        }
        finally
        {
            _deadline = outer;
        }
    }

    /// <summary>Insert the checks. Statements go on the line they guard, so line numbers in errors stay right.</summary>
    internal static SyntaxNode Instrument(SyntaxNode root) => new Rewriter().Visit(root);

    private sealed class Rewriter : CSharpSyntaxRewriter
    {
        private static StatementSyntax CheckCall() =>
            SyntaxFactory.ParseStatement("global::BACnetToolbox.Scripting.ScriptGuard.Check();").WithoutTrivia();

        private static BlockSyntax Guard(StatementSyntax body) => body is BlockSyntax block
            ? block.WithStatements(block.Statements.Insert(0, CheckCall()))
            : SyntaxFactory.Block(CheckCall(), body.WithoutTrivia()).WithTriviaFrom(body);

        public override SyntaxNode? VisitWhileStatement(WhileStatementSyntax node)
        {
            var n = (WhileStatementSyntax)base.VisitWhileStatement(node)!;
            return n.WithStatement(Guard(n.Statement));
        }

        public override SyntaxNode? VisitDoStatement(DoStatementSyntax node)
        {
            var n = (DoStatementSyntax)base.VisitDoStatement(node)!;
            return n.WithStatement(Guard(n.Statement));
        }

        public override SyntaxNode? VisitForStatement(ForStatementSyntax node)
        {
            var n = (ForStatementSyntax)base.VisitForStatement(node)!;
            return n.WithStatement(Guard(n.Statement));
        }

        public override SyntaxNode? VisitForEachStatement(ForEachStatementSyntax node)
        {
            var n = (ForEachStatementSyntax)base.VisitForEachStatement(node)!;
            return n.WithStatement(Guard(n.Statement));
        }

        public override SyntaxNode? VisitLabeledStatement(LabeledStatementSyntax node)
        {
            // goto loops: check at every label.
            var n = (LabeledStatementSyntax)base.VisitLabeledStatement(node)!;
            return n.WithStatement(Guard(n.Statement));
        }

        public override SyntaxNode? VisitMethodDeclaration(MethodDeclarationSyntax node)
        {
            var n = (MethodDeclarationSyntax)base.VisitMethodDeclaration(node)!;
            return n.Body is { } body ? n.WithBody(Guard(body))
                : n.ExpressionBody is { } e ? n.WithExpressionBody(null).WithSemicolonToken(default).WithBody(Expand(e, n.ReturnType, n.Modifiers))
                : n;
        }

        public override SyntaxNode? VisitLocalFunctionStatement(LocalFunctionStatementSyntax node)
        {
            var n = (LocalFunctionStatementSyntax)base.VisitLocalFunctionStatement(node)!;
            return n.Body is { } body ? n.WithBody(Guard(body))
                : n.ExpressionBody is { } e ? n.WithExpressionBody(null).WithSemicolonToken(default).WithBody(Expand(e, n.ReturnType, n.Modifiers))
                : n;
        }

        public override SyntaxNode? VisitParenthesizedLambdaExpression(ParenthesizedLambdaExpressionSyntax node)
        {
            var n = (ParenthesizedLambdaExpressionSyntax)base.VisitParenthesizedLambdaExpression(node)!;
            return n.Block is { } block ? n.WithBlock(Guard(block)) : n;
        }

        public override SyntaxNode? VisitSimpleLambdaExpression(SimpleLambdaExpressionSyntax node)
        {
            var n = (SimpleLambdaExpressionSyntax)base.VisitSimpleLambdaExpression(node)!;
            return n.Block is { } block ? n.WithBlock(Guard(block)) : n;
        }

        /// <summary><c>=> e</c> as <c>{ Check(); return e; }</c>, or <c>{ Check(); e; }</c> for void.</summary>
        private static BlockSyntax Expand(ArrowExpressionClauseSyntax arrow, TypeSyntax returnType, SyntaxTokenList modifiers)
        {
            var isVoid = returnType is PredefinedTypeSyntax { Keyword.RawKind: (int)SyntaxKind.VoidKeyword }
                || (modifiers.Any(SyntaxKind.AsyncKeyword) && returnType is IdentifierNameSyntax { Identifier.ValueText: "Task" or "ValueTask" });
            StatementSyntax body = isVoid ? SyntaxFactory.ExpressionStatement(arrow.Expression.WithoutTrivia()) : SyntaxFactory.ReturnStatement(arrow.Expression.WithoutTrivia());
            return SyntaxFactory.Block(CheckCall(), body.NormalizeWhitespace()).WithTriviaFrom(arrow);
        }
    }
}
