using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

static class SupportChat
{
    public static object Reply(string message)
    {
        var normalized = string.Concat(message.ToLowerInvariant().Normalize(NormalizationForm.FormD)
            .Where(character => CharUnicodeInfo.GetUnicodeCategory(character) != UnicodeCategory.NonSpacingMark));
        var words = Regex.Matches(normalized, @"[\p{L}\p{N}]+").Select(match => match.Value).ToHashSet();

        if (words.Overlaps(["status", "acompanhar", "andamento", "consultar"]))
            return new { reply = "Em Chamados, selecione um chamado para ver os detalhes e o status.", action = "tickets", category = "" };
        if (words.Overlaps(["senha", "login", "acesso", "entrar"]))
            return Open("Confira o e-mail e se o Caps Lock está desligado. Se o acesso continuar bloqueado, descreva o erro para a equipe. Evite incluir sua senha.", "Acesso");
        if (words.Overlaps(["rede", "internet", "wifi", "conexao", "vpn"]))
            return Open("Confira se outros sites também estão indisponíveis. Se precisar abrir um chamado, informe qual rede ou VPN está usando e quando a falha começou.", "Rede");
        if (words.Overlaps(["monitor", "impressora", "teclado", "computador", "equipamento"]))
            return Open("Confira as conexões do equipamento. Se o problema persistir, informe o modelo e o que acontece ao tentar usá-lo.", "Equipamento");
        if (words.Overlaps(["software", "programa", "aplicativo"]))
            return Open("Informe o nome do aplicativo e a mensagem de erro. Isso ajuda a equipe a reproduzir o problema.", "Software");
        if (words.Overlaps(["abrir", "criar", "chamado"]))
            return Open("Preencha o assunto e descreva o problema. Você poderá acompanhar o chamado assim que enviá-lo.", "Outro");

        return new { reply = "Posso orientar sobre acesso, rede, equipamentos e aplicativos. Também posso ajudar a abrir ou acompanhar um chamado.", action = "", category = "" };
    }

    private static object Open(string reply, string category) => new { reply, action = "open", category };
}

