namespace IdentityServer.Application.Common;

public sealed record PageRequest(int Page = 1, int PageSize = 25, string? Search = null)
{
    public const int MaxPageSize = 100;
    public const int MaxPage = 1_000_000; // keeps Skip within int: page=int.MaxValue used to overflow into a 500
    public int SafePage => Page < 1 ? 1 : Math.Min(Page, MaxPage);
    public int SafePageSize => PageSize < 1 ? 25 : Math.Min(PageSize, MaxPageSize);
    public int Skip => (SafePage - 1) * SafePageSize;
    public string? SafeSearch => string.IsNullOrWhiteSpace(Search) ? null : Search.Trim();
}

public sealed record PagedResult<T>(IReadOnlyList<T> Items, int Page, int PageSize, int Total)
{
    public int TotalPages => PageSize == 0 ? 0 : (int)Math.Ceiling(Total / (double)PageSize);
}
