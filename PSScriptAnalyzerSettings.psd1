@{
    # Estilo do projeto: saida colorida no console e funcoes que alteram o sistema sem -WhatIf.
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
