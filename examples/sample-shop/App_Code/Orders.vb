Public Class Orders
    ' "SELECT * FROM Orders WHERE Id = " & id   (a comment, must be ignored)
    Public Shared Function CurrentUserId() As Integer
        Return CType(HttpContext.Current.User, ShopPrincipal).UserId
    End Function

    Public Shared Function FindSql(name As String) As String
        Return "SELECT * FROM Orders WHERE Customer = '" & name & "'"
    End Function
End Class
