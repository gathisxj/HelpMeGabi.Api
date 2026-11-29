FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /source
COPY HelpMeGabi.Api.csproj ./
RUN dotnet restore HelpMeGabi.Api.csproj
COPY . ./
RUN dotnet publish HelpMeGabi.Api.csproj -c Release --no-restore -o /app /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app/ ./
ENV ASPNETCORE_HTTP_PORTS=10000
USER $APP_UID
EXPOSE 10000
ENTRYPOINT ["dotnet", "HelpMeGabi.Api.dll"]
